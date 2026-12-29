// Spectrex — Theme & UI
(function() {
    'use strict';

    // Theme
    var saved = localStorage.getItem('spectrex-theme') || 'dark';
    document.documentElement.setAttribute('data-theme', saved);
    updateThemeIcons(saved);

    window.toggleTheme = function() {
        var current = document.documentElement.getAttribute('data-theme');
        var next = current === 'dark' ? 'light' : 'dark';
        document.documentElement.setAttribute('data-theme', next);
        localStorage.setItem('spectrex-theme', next);
        updateThemeIcons(next);
    };

    function updateThemeIcons(theme) {
        var dark = document.getElementById('theme-icon-dark');
        var light = document.getElementById('theme-icon-light');
        if (dark && light) {
            dark.style.display = theme === 'dark' ? '' : 'none';
            light.style.display = theme === 'light' ? '' : 'none';
        }
    }

    // Result tabs
    document.addEventListener('DOMContentLoaded', function() {
        var tabs = document.querySelectorAll('.rtab');
        tabs.forEach(function(tab) {
            tab.addEventListener('click', function() {
                tabs.forEach(function(t) { t.classList.remove('active'); });
                tab.classList.add('active');
                document.querySelectorAll('.rpanel').forEach(function(p) { p.classList.remove('active'); });
                var panel = document.getElementById('panel-' + tab.dataset.panel);
                if (panel) panel.classList.add('active');
            });
        });
    });
})();
