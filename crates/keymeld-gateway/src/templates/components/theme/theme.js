// Delegated theme toggle — CSS switches icons from html[data-theme]; JS keeps aria-pressed synced.
(function() {
    function getCurrentTheme() {
        return document.documentElement.getAttribute('data-theme') ||
               (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    }

    function syncToggleUi(isDark) {
        const toggleBtn = document.getElementById('theme-toggle');
        if (toggleBtn) {
            toggleBtn.setAttribute('aria-pressed', isDark ? 'true' : 'false');
        }
    }

    function setTheme(theme) {
        document.documentElement.setAttribute('data-theme', theme);
        localStorage.setItem('keymeld-theme', theme);
        syncToggleUi(theme === 'dark');
    }

    document.addEventListener('click', (event) => {
        const el = event.target instanceof Element ? event.target : null;
        if (!el || !el.closest('#theme-toggle')) return;
        const current = getCurrentTheme();
        setTheme(current === 'dark' ? 'light' : 'dark');
    });

    function init() {
        syncToggleUi(getCurrentTheme() === 'dark');
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
