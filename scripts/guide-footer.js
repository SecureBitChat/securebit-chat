const guides = require('../config/chat-guides.json');
const mark = require('../src/components/ui/footer-mark.json');
const { esc } = require('./guide-parts');

// Static pages keep all navigation and the wordmark usable without the app bundle.
module.exports = function guideFooter({ code, slug, home, ui }) {
    const t = key => esc(ui[key]);
    const links = comparison => Object.keys(guides)
        .filter(key => key.startsWith('securebit-vs-') === comparison)
        .map(key => {
            const label = ui['guides.' + key];
            const split = code === 'en' ? 'SecureBit '.length : label.lastIndexOf(' ') + 1;
            const text = comparison && label.startsWith('SecureBit ')
                ? `<span class="sbf-long">${esc(label.slice(0, split))}</span>${esc(label.slice(split))}`
                : esc(label);
            return `<li><a href="${home}${key}/"${slug === key ? ' aria-current="page"' : ''}>${text}</a></li>`;
        }).join('');
    const gradient = (name, prefix) => `<linearGradient id="sbf-${name}" gradientUnits="userSpaceOnUse" x1="0" y1="20" x2="0" y2="200"><stop class="${prefix}1" offset="0"/><stop class="${prefix}2" offset="1"/></linearGradient>`;
    return `<footer class="sbf" id="guides"><div class="sbf-wrap">
        <div class="sbf-grid">
            <nav class="sbf-features" aria-label="${t('guides.title')}">
                <p>${t('footer.features')}</p><ul>${links(false)}</ul>
            </nav>
            <nav class="sbf-compare" aria-label="${t('guides.compare')}">
                <p>${t('footer.compare')}</p><ul>${links(true)}</ul>
            </nav>
            <nav class="sbf-app" aria-label="SecureBit">
                <p>SecureBit</p>
                <ul>
                    <li><a class="sbf-open" href="${home}">${t('footer.open')}</a></li>
                    <li><a href="/docs/" hreflang="en">${t('docs.home')}</a></li>
                    <li><a href="/docs/faq/" hreflang="en" aria-label="${t('docs.faq')}">${t('footer.faq')}</a></li>
                </ul>
            </nav>
        </div>
        <div class="sbf-bar"><span dir="ltr">© 2026 SecureBit.chat</span><a href="#top">${t('footer.top')} ↑</a></div>
        <svg class="sbf-mark" viewBox="-16 0 1032 220" aria-hidden="true" focusable="false">
            <defs>${gradient('silver','s')}${gradient('orange','o')}</defs>
            <path fill="url(#sbf-silver)" d="${mark.silver}" />
            <path fill="url(#sbf-orange)" d="${mark.orange}" />
        </svg>
    </div></footer>`;
};
