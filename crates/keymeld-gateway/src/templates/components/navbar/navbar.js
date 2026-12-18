// Delegated navbar burger toggle — avoids duplicate listeners across HTMX swaps.
(function() {
    function setMenuOpen(burger, open) {
        const targetId = burger.dataset.target;
        const target = targetId ? document.getElementById(targetId) : null;
        burger.classList.toggle('is-active', open);
        burger.setAttribute('aria-expanded', open ? 'true' : 'false');
        if (target) {
            target.classList.toggle('is-active', open);
        }
    }

    document.addEventListener('click', (event) => {
        const el = event.target instanceof Element ? event.target : null;
        if (!el) return;

        const burger = el.closest('.navbar-burger');
        if (burger) {
            setMenuOpen(burger, !burger.classList.contains('is-active'));
            return;
        }

        // Collapse mobile menu when navigating via a navbar link.
        if (el.closest('#navbarMenu .navbar-item')) {
            const activeBurger = document.querySelector('.navbar-burger.is-active');
            if (activeBurger) setMenuOpen(activeBurger, false);
        }
    });

    document.addEventListener('keydown', (event) => {
        if (event.key !== 'Escape') return;
        const activeBurger = document.querySelector('.navbar-burger.is-active');
        if (activeBurger) {
            setMenuOpen(activeBurger, false);
            activeBurger.focus();
        }
    });
})();
