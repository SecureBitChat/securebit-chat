// Static counterpart of Header.jsx for documents that don't load the chat runtime.
const { version } = require('../package.json');
const site = require('../locales/site.json');
const languages = site.locales.map(code => ({ code, ...require('../locales/' + code + '.json') }));
const esc = s => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;');
const svg = (path, size = 15) => `<svg aria-hidden="true" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${size === 11 ? 2.4 : 1.9}" stroke-linecap="round" stroke-linejoin="round">${path}</svg>`;
const arrow = svg('<path d="M6 9l6 6 6-6"/>', 11);
const ICON = {
    system: '<rect x="2.5" y="4" width="19" height="13" rx="2"/><path d="M8 20.5h8M12 17.5v3"/>',
    light: '<circle cx="12" cy="12" r="4.2"/><path d="M12 2.6v2.4M12 19v2.4M2.6 12h2.4M19 12h2.4M5.3 5.3l1.7 1.7M17 17l1.7 1.7M18.7 5.3L17 7M7 17l-1.7 1.7"/>',
    dark: '<path d="M20.5 14.3A8.6 8.6 0 0 1 9.7 3.5a8.6 8.6 0 1 0 10.8 10.8z"/>',
};

function assets(stamp) {
    return `<script src="/src/scripts/theme-boot.js?v=${stamp}"></script>
    <link rel="stylesheet" href="/src/styles/theme.css?v=${stamp}">
    <link rel="stylesheet" href="/src/styles/public-header.css?v=${stamp}">
    <script defer src="/src/scripts/public-header.js?v=${stamp}"></script>`;
}

function header(code = 'en', slug = '', available) {
    const locale = languages.find(l => l.code === code);
    const t = key => esc(locale.ui[key] || languages[0].ui[key]);
    const home = lang => lang === site.defaultLocale ? '/' : '/' + lang + '/';
    const links = languages.filter(l => !available || available.has(l.htmlLang)).map(l => {
        const href = home(l.code) + (slug ? slug + '/' : '');
        const current = slug && l.code === code ? ' aria-current="page"' : '';
        return `<a href="${href}" data-lang="${l.code}" hreflang="${l.htmlLang}" lang="${l.htmlLang}"${current}><bdi>${esc(l.nativeName)}</bdi></a>`;
    });
    const modes = Object.keys(ICON).map(mode =>
        `<button type="button" data-mode="${mode}">${svg(ICON[mode])}${t('theme.' + mode)}</button>`);
    return `<header class="sb-public">
    <div class="sb-row">
        <a class="sb-home" href="${home(code)}">
            <img width="36" height="36" src="/logo/securebit-mark.svg" alt="">
            <span><span class="sb-word">SecureBit <bdi>v${version}</bdi></span><span class="sb-tag">${t('hdr.tagline')}</span></span>
        </a>
        <details class="sb-language">
            <summary aria-label="${t('language.label')}">${esc(locale.abbr)}${arrow}</summary>
            <div>${slug ? '' : '<small>Documentation is in English. Open SecureBit in</small>'}${links.join('')}</div>
        </details>
        <details class="sb-theme" hidden>
            <summary aria-label="${t('theme.label')}">${svg(ICON.system)}${arrow}</summary>
            <div>${modes.join('')}</div>
        </details>
    </div>
</header>`;
}
module.exports = { assets, header };
