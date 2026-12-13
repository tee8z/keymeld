"""Paths, artifacts, the host build lock, and process helpers shared by the harness commands."""

import fcntl
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]  # the workspace
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "scripts"))
import crap  # noqa: E402,F401  (scripts/crap.py: test-code spans and report areas)

# Everything that decides the mutants, the coverage map, or a verdict. Artifacts are keyed by a
# hash of these, so a map made at one commit is reused by later commits that change only scripts
# or documentation.
CODE_INPUTS = tuple(
    p
    for p in (
        "crates",
        "Cargo.lock",
        "Cargo.toml",
        "rust-toolchain.toml",
        ".cargo/mutants.toml",
        "flake.lock",
    )
    if (ROOT / p).exists()
)
# Sources whose executed lines the coverage map records: production code, and the in-crate tests
# that compile with it (a constant can be used in either).
def mapped_source(relative):
    in_crate = "/src/" in relative or "/tests/internal/" in relative
    return relative.startswith("crates/") and in_crate


# cargo-mutants marks each replacement with this comment; the harness writes the same text, so a
# batch's mutated file is byte for byte the file cargo-mutants tests.
MARK = " /* ~ changed by cargo-mutants ~ */"


class Stop(Exception):
    """Ends the command with a message instead of a traceback."""


def log(message):
    print(time.strftime("%H:%M:%S"), message, flush=True)


def git(*args):
    result = subprocess.run(
        ["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True
    )
    return result.stdout.strip()


def code_version():
    """(code id, commit) of the committed workspace; refuses uncommitted changes to the code."""
    dirty = git("status", "--porcelain", "--", *CODE_INPUTS)
    if dirty:
        raise Stop("Commit the workspace first; the harness tests one exact commit:\n" + dirty)
    objects = git("rev-parse", *(f"HEAD:./{path}" for path in CODE_INPUTS))
    return hashlib.sha1(objects.encode()).hexdigest()[:12], git("rev-parse", "HEAD")


class Work:
    """Where one code version's artifacts and the reusable build trees live."""

    def __init__(self, root, code, commit):
        self.root = Path(root).resolve()
        self.code = code
        self.commit = commit
        self.dir = self.root / code  # small JSON artifacts and reports, kept
        self.scratch = self.root / "scratch"  # mutated copy and its build directory
        self.coverage = self.root / "coverage"  # instrumented build and per-test profiles
        self.verify = self.root / "verify"  # copy that cargo-mutants mutates in place
        self.dir.mkdir(parents=True, exist_ok=True)

    def path(self, name):
        return self.dir / name

    def read(self, name):
        path = self.path(name)
        if not path.is_file():
            raise Stop(f"{path} is missing; run the earlier steps first (see --help)")
        return json.loads(path.read_text(encoding="utf-8"))

    def write(self, name, value):
        write_json(self.path(name), value)


def write_json(path, value):
    """Replace `path` atomically, so an interrupted write never leaves half a file."""
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=1) + "\n", encoding="utf-8")
    temporary.replace(path)


def append_json_line(path, value):
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(value) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def read_json_lines(path):
    if not path.is_file():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def batch_records(work):
    """Every tested batch of this code version, from every plan and shard."""
    return [
        record
        for path in sorted(work.dir.glob("results-*.jsonl"))
        for record in read_json_lines(path)
    ]


def require_free_space(path, minimum_gb):
    free = shutil.disk_usage(path).free / 2**30
    if free < minimum_gb:
        raise Stop(
            f"only {free:.0f} GB free on {socket.gethostname()} (minimum {minimum_gb} GB); "
            "remove finished build directories first (mutants.py clean)"
        )


def gate_held(path):
    """True while a gate holds the gate lock (scripts/remote-gate.sh)."""
    with open(path, "a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(handle, fcntl.LOCK_UN)
        return False


def wait_for_gate(path):
    """Wait while a gate holds the gate lock, so no batch, map, or verify run starts beside a
    gate's tests and pushes either towards its timeouts."""
    if not gate_held(path):
        return
    log("waiting for the gate on this host to finish")
    with open(path, "a") as handle:
        fcntl.flock(handle, fcntl.LOCK_SH)
        fcntl.flock(handle, fcntl.LOCK_UN)


# The marker files build_lock derives beside the named build lock. flock locks belong to the
# open file description, so two open() calls of one file conflict even inside one process:
# naming a marker as the build lock took LOCK_EX on batch.lock, then blocked forever taking
# LOCK_SH on a second descriptor of the same file (26 Nov: `--lock .../batch.lock`, one PID
# holding the write lock and waiting on its own read lock).
MARKER_LOCKS = ("batch.lock", "gate.lock")
_HELD_LOCKS = set()  # build locks this process holds, so nested use never waits on itself


@contextmanager
def build_lock(path):
    """Hold the host-wide build lock that rcargo-style lanes share, if one is named, while no gate
    runs on the host. batch.lock beside it marks the harness's own work; a starting gate waits a
    while for it (scripts/remote-gate.sh), and gate.lock keeps new work from starting."""
    if not path:
        yield
        return
    path = Path(path)
    if path.name in MARKER_LOCKS:
        raise Stop(
            f"--lock names the {path.name} marker, which build_lock itself takes beside the "
            "build lock; locking it here deadlocks. Name the build lock instead "
            f"(cargo.lock in {path.parent})"
        )
    held = str(path.resolve())
    if held in _HELD_LOCKS:
        yield  # already ours: a second flock on the same file would wait on this process
        return
    gate = path.with_name("gate.lock")
    with open(path, "a") as handle, open(path.with_name("batch.lock"), "a") as batch:
        while True:
            wait_for_gate(gate)
            fcntl.flock(handle, fcntl.LOCK_EX)
            fcntl.flock(batch, fcntl.LOCK_SH)
            # A gate may have started while this run queued for the build lock.
            if not gate_held(gate):
                break
            fcntl.flock(batch, fcntl.LOCK_UN)
            fcntl.flock(handle, fcntl.LOCK_UN)
        _HELD_LOCKS.add(held)
        try:
            yield
        finally:
            _HELD_LOCKS.discard(held)
            fcntl.flock(batch, fcntl.LOCK_UN)
            fcntl.flock(handle, fcntl.LOCK_UN)
    # Let a waiting build take the lock before the next batch asks for it again.
    time.sleep(2)


def cargo_environment(jobs, **extra):
    environment = dict(os.environ)
    environment.update(CARGO_TERM_COLOR="never", CARGO_BUILD_JOBS=str(jobs))
    # Instrumented binaries write default_*.profraw into the working directory unless told
    # otherwise; keep the trees clean even when a stray instrumented binary runs.
    environment.setdefault("LLVM_PROFILE_FILE", "/dev/null")
    # A property test that fails under a mutant would save its seed beside the test file or in
    # proptest-regressions/ in the copy. The copy outlives the mutant, so the seed would steer
    # later mutants' runs.
    environment.setdefault("PROPTEST_DISABLE_FAILURE_PERSISTENCE", "1")
    environment.update({key: str(value) for key, value in extra.items()})
    return environment


def run_logged(command, cwd, environment, log_path):
    """Run `command`, appending its output to `log_path`; returns (exit status, output)."""
    started = time.monotonic()
    result = subprocess.run(
        command, cwd=cwd, env=environment, capture_output=True, text=True, errors="replace"
    )
    output = result.stdout + result.stderr
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(f"$ {' '.join(map(str, command))}  # {time.monotonic() - started:.0f}s\n")
        handle.write(result.stderr)
    return result.returncode, result.stdout, output


def copy_workspace(destination, code):
    """A pristine copy of the committed workspace at `destination`, keeping its build directory.

    The copy holds the committed files only, so local build products never leak into it. A copy
    of another code version is refreshed in place; its target/ stays for incremental builds.
    """
    stamp = destination / ".mutants-code"
    current = stamp.is_file() and stamp.read_text().strip() == code
    if current and (destination / "Cargo.toml").is_file():
        return
    destination.mkdir(parents=True, exist_ok=True)
    for entry in destination.iterdir():
        if entry.name != "target":
            shutil.rmtree(entry) if entry.is_dir() else entry.unlink()
    archive = subprocess.run(
        ["git", "-C", str(ROOT), "archive", "--format=tar", "HEAD"],
        check=True,
        capture_output=True,
    ).stdout
    subprocess.run(["tar", "-x", "-C", str(destination)], input=archive, check=True)
    if not (destination / "Cargo.toml").is_file():
        raise Stop(f"the copy of the workspace at {destination} has no Cargo.toml")
    stamp.write_text(code + "\n")


def restore_files(copy, relatives):
    """Put the committed text of each file back into `copy`."""
    for relative in relatives:
        shutil.copyfile(ROOT / relative, copy / relative)


def host_triple():
    output = subprocess.run(["rustc", "-vV"], check=True, capture_output=True, text=True).stdout
    return next(line.split()[1] for line in output.splitlines() if line.startswith("host:"))


def short(name, limit=110):
    return name if len(name) <= limit else name[: limit - 1] + "…"
