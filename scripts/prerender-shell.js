const roadmap = require('../config/roadmap.json');
// Localized HTML for the first paint and for visitors without JavaScript.
// React replaces the entire root, including these scoped styles, on mount.

const guideLabels = require('../config/chat-guides.json');

/** Escape for HTML *text*, not attributes — build-i18n's attr() covers those. */
const esc = (value) =>
    String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');

const STYLE = `<style>
/* React removes this on mount. Reveal the static page if the bundle stalls. */
.sb-boot{position:fixed;inset:0;z-index:10;display:flex;align-items:center;justify-content:center;background:var(--sb-bg);animation:sbBootFallback 0s 5s forwards}
@keyframes sbBootFallback{to{visibility:hidden}}
.sb-boot svg{width:62px;height:auto;display:block;animation:sbBootPulse 1.8s ease-in-out infinite}
@keyframes sbBootPulse{0%,100%{opacity:.32;transform:scale(.97)}50%{opacity:1;transform:scale(1)}}
@media (prefers-reduced-motion:reduce){.sb-boot svg{animation:none;opacity:.75}}
</style>
<noscript><style>
.sb-boot{display:none}
.sb-pre-badges{display:none}
</style></noscript>
<style>
.sb-pre{background:var(--sb-bg);color:var(--sb-text-2);font-family:Inter,system-ui,-apple-system,"Segoe UI",sans-serif;line-height:1.6;padding:56px 24px 72px;margin:0}
.sb-pre .sb-pre-in{max-width:940px;margin:0 auto;display:flex;flex-direction:column;gap:56px}
.sb-pre .sb-pre-brand{font-size:13px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:var(--sb-orange);margin:0 0 18px}
.sb-pre h1{font-size:clamp(28px,5vw,40px);font-weight:800;letter-spacing:-1.1px;line-height:1.12;color:var(--sb-text-1);margin:0 0 14px}
.sb-pre h2{font-size:23px;font-weight:700;letter-spacing:-.5px;color:var(--sb-text-1);margin:0 0 8px}
.sb-pre h3{font-size:17px;font-weight:700;letter-spacing:-.2px;color:var(--sb-text-2);margin:0 0 6px}
.sb-pre p{margin:0 0 10px;color:var(--sb-text-7);font-size:15px;max-width:62ch}
.sb-pre .sb-pre-lead{font-size:16px;color:var(--sb-text-5);max-width:52ch}
.sb-pre .sb-pre-eyebrow{font-size:11px;font-weight:700;letter-spacing:.13em;text-transform:uppercase;color:var(--sb-text-9);margin:0 0 6px}
.sb-pre .sb-pre-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:18px;margin-top:22px;padding:0;list-style:none}
.sb-pre .sb-pre-card{background:var(--sb-surface);border:1px solid rgba(var(--sb-ink),.07);border-radius:10px;padding:18px 20px}
.sb-pre .sb-pre-tags{margin:10px 0 0;padding:0;list-style:none;display:flex;flex-wrap:wrap;gap:6px}
.sb-pre .sb-pre-tags li{font-size:11.5px;color:var(--sb-green);background:rgba(var(--sb-green-rgb),.09);border:1px solid rgba(var(--sb-green-rgb),.18);border-radius:4px;padding:2px 7px}
.sb-pre .sb-pre-steps{margin:22px 0 0;padding:0;list-style:none;display:flex;flex-direction:column;gap:2px}
.sb-pre .sb-pre-steps li{border-top:1px solid rgba(var(--sb-ink),.06);padding:13px 0;display:flex;flex-wrap:wrap;gap:2px 14px;align-items:baseline}
.sb-pre .sb-pre-steps h3{margin:0;font-size:15.5px}
.sb-pre .sb-pre-steps .sb-pre-when{font-size:12px;color:var(--sb-text-9);margin-inline-start:auto;white-space:nowrap}
.sb-pre .sb-pre-steps p{flex:1 1 100%;margin:2px 0 0;font-size:14px}
.sb-pre .sb-pre-docs{margin:14px 0 0;padding:0;list-style:none;display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:2px 24px}
.sb-pre .sb-pre-docs li{padding:8px 0;border-top:1px solid rgba(var(--sb-ink),.06);font-size:14.5px}
.sb-pre a{color:var(--sb-orange);text-underline-offset:2px}
/* Match the React landing panel. Reserve the diagram log and badge rows
   so the headline stays in place as the interactive view mounts. */
@media (scripting:enabled){
 .sb-pre{padding:0;font-family:inherit}
 .sb-pre .sb-pre-in{max-width:none}
 .sb-pre-in>header{position:relative;box-sizing:border-box;display:flex;flex-direction:column;justify-content:space-between;gap:36px;min-height:100vh;padding:46px;width:calc(52.5% - 61px);background:radial-gradient(900px 600px at 25% 18%,rgba(var(--sb-orange-rgb),.07),transparent 62%),radial-gradient(800px 700px at 80% 92%,rgba(var(--sb-green-rgb),.06),transparent 60%),var(--sb-bg-deep)}
 .sb-pre-hero{display:flex;flex:1;flex-direction:column;justify-content:center;max-width:560px}
 .sb-pre-badges{display:flex;flex-wrap:wrap;gap:8px}
 .sb-pre-badges span{display:inline-flex;gap:6px;align-items:center;padding:6px 11px;border-radius:8px;border:1px solid rgba(var(--sb-ink),.07);background:rgba(var(--sb-ink),.025);font:500 11px/1.6 "JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--sb-text-6)}
 .sb-pre-badges span:before{content:"";width:5px;height:5px;border-radius:50%;background:var(--sb-green-solid)}
 /* Mirror the taller Nastaliq line boxes in rtl.css, including three log rows. */
 .sb-pre:lang(ur) .sb-pre-badges span{line-height:2}
 .sb-pre .sb-pre-brand{display:none}
 .sb-pre h1{font-size:34px;line-height:1.1;max-width:560px}
 .sb-pre .sb-pre-lead{font-size:14.5px;max-width:390px;color:var(--sb-text-7);margin:0 0 38px}
 .sb-pre-in>section{width:min(940px,92%);margin:auto}
}
@media (scripting:enabled) and (max-width:839px){.sb-pre-in>header{width:100%}}
@media (scripting:enabled) and (max-width:560px){.sb-pre-in>header{padding:30px 22px}}
@media (prefers-reduced-motion:reduce){.sb-pre *{animation:none!important;transition:none!important}}
</style>`;

/**
 * Build the block for one locale.
 *
 * Strings are read through a lookup that falls back to the default locale and then to
 * nothing: a locale that gains a key before its translation lands should render one
 * English line, not an empty heading or the literal key.
 */
function prerenderShell(site, code, docs = []) {
    const ui = site.byCode[code].ui || {};
    const fallback = site.byCode[site.defaultLocale].ui || {};
    const s = (key) => {
        const value = ui[key] !== undefined ? ui[key] : fallback[key];
        return typeof value === 'string' ? value : '';
    };
    const list = (key) => {
        const value = ui[key] !== undefined ? ui[key] : fallback[key];
        return Array.isArray(value) ? value : [];
    };

    const boot = `<div class="sb-boot" aria-hidden="true">
  <svg viewBox="276 240 700 760" xmlns="http://www.w3.org/2000/svg" focusable="false">
    <defs>
      <linearGradient id="sbBootSilver" x1="0" y1="0" x2="0.35" y2="1"><stop offset="0" stop-color="#fdfdff"/><stop offset="0.20" stop-color="#e7e7ec"/><stop offset="0.46" stop-color="#c4c4cb"/><stop offset="0.72" stop-color="#a4a4ac"/><stop offset="1" stop-color="#86868d"/></linearGradient>
      <linearGradient id="sbBootOrange" x1="0" y1="0" x2="0.25" y2="1"><stop offset="0" stop-color="#ffb84d"/><stop offset="0.27" stop-color="#ff9a33"/><stop offset="0.58" stop-color="#fb7d16"/><stop offset="1" stop-color="#db5d04"/></linearGradient>
    </defs>
    <path fill="url(#sbBootSilver)" fill-rule="nonzero" d="m 835.26446,352.56633 102.39051,-103.90366 -418.64101,1.00877 c 0,0 -171.69323,1.22309 -222.43455,167.96079 -52.34251,171.99925 77.67556,253.20215 77.67556,253.20215 0,0 35.54922,23.82856 79.77792,31.68982 15.73869,2.39372 79.16695,1.09532 79.16695,1.09532 54.47377,-10.08773 41.40629,-81.22528 -10.65516,-77.67557 C 492.06451,630.5166 372.5156,615.45079 386.86464,469.07968 415.02639,353.31661 520.52712,353.57511 520.52712,353.57511 Z"/>
    <path fill="url(#sbBootOrange)" fill-rule="nonzero" d="m 289.24744,881.29522 95.22696,-95.94027 369.13823,1.06997 C 873.15229,774.31964 863.51011,647.63259 863.51011,647.63259 846.7608,546.1216 749.51871,545.49427 749.51871,545.49427 l -232.01791,0.25219 c -37.80546,-8.91638 -37.85435,-49.4299 -37.85435,-49.4299 0,0 -1.56131,-38.07813 40.52401,-46.63785 l 260.62023,-0.7745 c 170.83788,24.60922 185.61432,187.63187 185.61432,187.63187 0,0 18.85523,117.07655 -90.63794,200.89054 l -0.62454,154.4184 -144.79052,-110.68137 z"/>
    <path fill="url(#sbBootOrange)" d="m 658.38568,658.74237 a 27.462458,27.462458 0 0 1 -27.43073,27.46244 27.462458,27.462458 0 0 1 -27.49412,-27.39898 27.462458,27.462458 0 0 1 27.36719,-27.52575 27.462458,27.462458 0 0 1 27.55736,27.33536 z"/>
    <path fill="url(#sbBootOrange)" d="m 748.42871,659.07971 a 27.462458,27.462458 0 0 1 -27.43073,27.46244 27.462458,27.462458 0 0 1 -27.49412,-27.39898 27.462458,27.462458 0 0 1 27.36719,-27.52575 27.462458,27.462458 0 0 1 27.55736,27.33537 z"/>
  </svg>
</div>`;

    const out = [];

    // Hero. One <h1> per page, carrying the product's own claim rather than its name —
    // the name is already in <title>, the claim is what a category query matches.
    const headline = [s('hero.headlineTop'), s('hero.headlineBottom')].filter(Boolean);
    out.push(
        '  <header>',
        '    <div class="sb-pre-hero">',
        `    <p class="sb-pre-brand">${esc(site.siteName)}</p>`,
        `    <h1>${headline.map(esc).join('<br>')}</h1>`,
        `    <p class="sb-pre-lead">${esc(s('hero.subheading'))}</p>`,
        '    </div>',
        `    <div class="sb-pre-badges">${['SB3 · ML-KEM-1024', 'AES-256-GCM', 'SFrame', s('sec.pfsShort')].map(label => `<span>${esc(label)}</span>`).join('')}</div>`,
        '  </header>'
    );

    // What the product is, in its own terms. These five cards are the densest piece of
    // vocabulary the site owns — SB3, DTLS, forward secrecy, SFrame — and the
    // only place a category search has anything to match on.
    const cards = ['s1', 's2', 's3', 's4', 's5']
        .map((id) => {
            const title = [s(`unique.${id}.titleTop`), s(`unique.${id}.titleBottom`)].filter(Boolean).join(' ');
            const desc = s(`unique.${id}.desc`);
            if (!title && !desc) return '';
            const tags = list(`unique.${id}.tags`);
            return [
                '      <li class="sb-pre-card">',
                title ? `        <h3>${esc(title)}</h3>` : '',
                desc ? `        <p>${esc(desc)}</p>` : '',
                tags.length
                    ? `        <ul class="sb-pre-tags">${tags.map((tag) => `<li>${esc(tag)}</li>`).join('')}</ul>`
                    : '',
                '      </li>',
            ].filter(Boolean).join('\n');
        })
        .filter(Boolean);

    if (cards.length) {
        out.push(
            '  <section>',
            `    <p class="sb-pre-eyebrow">${esc(s('unique.eyebrow'))}</p>`,
            `    <h2>${esc(s('unique.heading'))}</h2>`,
            '    <ul class="sb-pre-grid">',
            ...cards,
            '    </ul>',
            '  </section>'
        );
    }

    // The roadmap is a genuine timeline, so it is a numbered list and nothing else is.
    // Feature bullets are left to the app: thirteen releases of them would triple this
    // block's weight to say what the titles already say.
    const releases = [];
    for (const { k, status } of roadmap) {
        const title = s(`roadmap.${k}.title`);
        if (!title) continue;
        const date = s(`roadmap.${k}.date`);
        const when = status === 'dev' ? [s('roadmap.status.dev'), date].filter(Boolean).join(' · ') : date;
        const sub = s(`roadmap.${k}.sub`);
        releases.push(
            [
                '      <li>',
                `        <h3>${esc(title)}</h3>`,
                when ? `        <span class="sb-pre-when">${esc(when)}</span>` : '',
                sub ? `        <p>${esc(sub)}</p>` : '',
                '      </li>',
            ].filter(Boolean).join('\n')
        );
    }

    if (releases.length) {
        out.push(
            '  <section>',
            `    <p class="sb-pre-eyebrow">${esc(s('roadmap.eyebrow'))}</p>`,
            `    <h2>${esc(s('roadmap.heading'))}</h2>`,
            `    <p>${esc(s('roadmap.subheading'))}</p>`,
            '    <ol class="sb-pre-steps">',
            ...releases,
            '    </ol>',
            '  </section>'
        );
    }

    // One outbound link, to the repository. It is the site's only real corroboration —
    // the thing a reader checks when a privacy claim needs backing.
    out.push(
        '  <section>',
        `    <h2>${esc(s('community.title'))}</h2>`,
        `    <p>${esc(s('community.description'))}</p>`,
        `    <p><a href="${esc(site.repository)}" rel="noopener">${esc(s('community.github'))}</a></p>`,
        '  </section>'
    );

    out.push('  <footer>');
    if (code === site.defaultLocale || site.byCode[code].guides) {
        const base = code === site.defaultLocale ? '/' : '/' + code + '/';
        for (const [key, comparison] of [['guides.title', false], ['guides.compare', true]]) {
            const slugs = Object.keys(guideLabels).filter(slug => slug.startsWith('securebit-vs-') === comparison);
            out.push(
                '  <section>',
                `    <h2>${esc(s(key))}</h2>`,
                '    <ul class="sb-pre-docs">',
                ...slugs.map(slug =>
                    `      <li><a href="${base}${slug}/">${esc(s('guides.' + slug))}</a></li>`),
                '    </ul>',
                '  </section>'
            );
        }
    }
    // Use the same labels as the interactive footer for the main help topics.
    if (docs.length) {
        out.push(
            '  <section>',
            `    <p class="sb-pre-eyebrow">${esc(s('docs.home'))}${code === 'en' ? '' : ' (EN)'}</p>`,
            '    <ul class="sb-pre-docs">',
            ...docs.map((doc) => {
                const topic = doc.url.split('/')[2] || 'home';
                const label = s(`docs.${topic}`);
                const lang = label ? '' : ' lang="en" dir="ltr"';
                return `      <li><a href="${esc(doc.url)}" hreflang="en"${lang}>${esc(label || doc.title)}</a></li>`;
            }),
            '    </ul>',
            '  </section>'
        );
    }

    out.push('  </footer>');

    return `${STYLE}
${boot}
<div class="sb-pre">
  <div class="sb-pre-in">
${out.join('\n')}
  </div>
</div>`;
}

module.exports = { prerenderShell };
