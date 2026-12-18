(() => {
    const header = document.querySelector('.sb-public');
    const menus = header.querySelectorAll('details');
    const theme = header.querySelector('.sb-theme');
    const api = window.SecureBitTheme;
    if (api) {
        const render = mode => {
            for (const button of theme.querySelectorAll('button')) {
                const active = button.dataset.mode === mode;
                button.setAttribute('aria-pressed', String(active));
                if (active) theme.querySelector('summary svg').replaceWith(button.querySelector('svg').cloneNode(true));
            }
        };
        render(api.get());
        api.subscribe(render);
        theme.hidden = false;
        theme.addEventListener('click', event => {
            const button = event.target.closest('button');
            if (!button) return;
            api.set(button.dataset.mode);
            theme.open = false;
            theme.querySelector('summary').focus();
        });
    }
    header.addEventListener('click', event => {
        const link = event.target.closest('[data-lang]');
        if (link) {
            try { localStorage.setItem('securebit-locale', link.dataset.lang); } catch {}
        }
    });
    const closeOthers = event => {
        for (const menu of menus) if (!menu.contains(event.target)) menu.open = false;
    };
    document.addEventListener('pointerdown', closeOthers);
    document.addEventListener('focusin', closeOthers);
    document.addEventListener('keydown', event => {
        if (event.key !== 'Escape') return;
        for (const menu of menus) if (menu.open) {
            menu.open = false;
            menu.querySelector('summary').focus();
        }
    });
    const scroll = () => header.classList.toggle('scrolled', window.scrollY > 8);
    scroll();
    window.addEventListener('scroll', scroll, { passive: true });
})();
