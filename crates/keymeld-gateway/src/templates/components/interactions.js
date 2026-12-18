// Delegated clipboard copy, polling focus guard, and clickable session-row fallback.
(function() {
    function announce(message) {
        const live = document.getElementById('km-live-status');
        if (!live) return;
        live.textContent = '';
        requestAnimationFrame(() => {
            live.textContent = message;
        });
    }

    async function handleCopy(button) {
        const text = button.dataset.copy;
        if (!text) return;
        const labelEl = button.querySelector('[data-copy-label]');
        if (labelEl && !button.dataset.originalLabel) {
            button.dataset.originalLabel = labelEl.textContent || 'Copy';
        }
        if (button._copyTimer) {
            clearTimeout(button._copyTimer);
        }

        try {
            await navigator.clipboard.writeText(text);
            button.classList.add('copied');
            if (labelEl) labelEl.textContent = 'Copied';
            announce(button.dataset.copyAnnounce || 'Copied to clipboard');
        } catch {
            if (labelEl) labelEl.textContent = 'Copy failed';
            announce('Copy failed');
        }

        button._copyTimer = setTimeout(() => {
            button.classList.remove('copied');
            if (labelEl && button.dataset.originalLabel) {
                labelEl.textContent = button.dataset.originalLabel;
            }
        }, 1500);
    }

    document.addEventListener('click', (event) => {
        const el = event.target instanceof Element ? event.target : null;
        if (!el) return;

        const copyBtn = el.closest('[data-copy]');
        if (copyBtn) {
            event.preventDefault();
            event.stopPropagation();
            handleCopy(copyBtn);
            return;
        }

        // Allow clicking anywhere on a session row (except interactive descendants)
        // to activate its real keyboard-accessible anchor.
        const row = el.closest('tr.is-clickable[data-row-link]');
        if (row && !el.closest('a, button, input, summary, details')) {
            const sel = window.getSelection && window.getSelection();
            if (sel && sel.toString().length > 0) return;
            const link = row.querySelector('a.session-id-link');
            if (link) link.click();
        }
    });

    // Pause background polling when tab is hidden, focus is inside the target,
    // or the operator is selecting text inside it.
    function shouldPausePoll(target) {
        if (!target || target.getAttribute('data-poll') !== 'true') return false;
        if (document.hidden) return true;
        if (document.activeElement && target.contains(document.activeElement)) return true;
        const sel = window.getSelection && window.getSelection();
        if (sel && !sel.isCollapsed && sel.anchorNode && target.contains(sel.anchorNode)) {
            return true;
        }
        return false;
    }

    function onBeforeRequest(event) {
        const detail = event.detail || {};
        const ctx = detail.ctx || detail;
        const source = ctx.sourceElement || event.target;
        const target = ctx.target || source;
        if (source instanceof Element && shouldPausePoll(source)) {
            event.preventDefault();
        } else if (target instanceof Element && shouldPausePoll(target)) {
            event.preventDefault();
        }
    }

    document.addEventListener('htmx:before:request', onBeforeRequest);
    document.addEventListener('htmx:beforeRequest', onBeforeRequest);
})();
