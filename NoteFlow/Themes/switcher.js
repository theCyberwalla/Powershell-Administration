// NoteFlow Theme Switcher
// Handles dark/light mode toggle with localStorage persistence
(function () {
    'use strict';

    var STORAGE_KEY = 'noteflow-dark-mode';

    function isDarkMode() {
        var stored = localStorage.getItem(STORAGE_KEY);
        if (stored !== null) return stored === 'true';
        return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    }

    function applyTheme(dark) {
        document.body.classList.toggle('dark', dark);
        var btn = document.getElementById('themeToggle');
        if (btn) {
            btn.textContent = dark ? '\u2600' : '\u263E'; // sun or moon
            btn.title = dark ? 'Switch to light mode' : 'Switch to dark mode';
        }
    }

    function init() {
        applyTheme(isDarkMode());
        var btn = document.getElementById('themeToggle');
        if (btn) {
            btn.addEventListener('click', function () {
                var dark = !document.body.classList.contains('dark');
                localStorage.setItem(STORAGE_KEY, dark.toString());
                applyTheme(dark);
            });
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
