// The localized pages are generated, so the thing worth asserting is not their
// content but the invariants a generator can silently break: that the committed
// HTML is what the template actually produces, that every locale carries its own
// canonical rather than pointing at the default one, and that the hreflang cluster
// is complete. A canonical that points elsewhere tells Google not to index the page
// at all, which is the exact opposite of why the locale exists.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync, writeFileSync, existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const read = (rel) => readFileSync(path.join(ROOT, rel), 'utf8');

const site = JSON.parse(read('locales/site.json'));
const guideSlugs = Object.keys(JSON.parse(read('config/chat-guides.json')));
const localeFile = (code) => JSON.parse(read(`locales/${code}.json`));
const pageFor = (code) => (code === site.defaultLocale ? 'index.html' : `${code}/index.html`);
const urlFor = (code) => (code === site.defaultLocale ? `${site.baseUrl}/` : `${site.baseUrl}/${code}/`);

// Every locale in the registry must have a file and a generated page.
{
    assert.ok(site.locales.includes(site.defaultLocale), 'defaultLocale must be listed in locales');
    for (const code of site.locales) {
        assert.ok(existsSync(path.join(ROOT, `locales/${code}.json`)), `locales/${code}.json is missing`);
        assert.ok(existsSync(path.join(ROOT, pageFor(code))), `${pageFor(code)} was never generated`);
    }
}

// The committed pages must be exactly what the generator produces. If someone edits
// index.html by hand the change is lost on the next build, so catch it here instead.
{
    const before = Object.fromEntries(site.locales.map((code) => [code, read(pageFor(code))]));
    execFileSync('node', [path.join(ROOT, 'scripts/build-i18n.js')], { stdio: 'pipe' });
    for (const code of site.locales) {
        assert.equal(
            read(pageFor(code)), before[code],
            `${pageFor(code)} is not what scripts/build-i18n.js generates — edit templates/ or locales/, then run \`npm run build:i18n\``
        );
    }
}

// Per-locale SEO identity.
for (const code of site.locales) {
    const html = read(pageFor(code));
    const locale = localeFile(code);

    assert.match(html, new RegExp(`<html lang="${locale.htmlLang}" dir="${locale.dir}">`), `${code}: wrong <html lang>/<html dir>`);
    assert.ok(
        html.includes(`<link rel="canonical" href="${urlFor(code)}">`),
        `${code}: canonical must point at its own URL, not another locale's`
    );
    assert.ok(html.includes(`<title>${locale.meta.title}</title>`), `${code}: title not from the locale file`);
    assert.ok(html.includes(`content="${locale.ogLocale}"`), `${code}: og:locale missing`);

    assert.equal((html.match(/<h1>/g) || []).length, 1, code);
    assert.ok(html.includes(`<meta name="description" content="${locale.meta.description}">`));
    for (const topic of ['home', 'faq', 'cryptography', 'calls']) {
        const url = topic === 'home' ? '/docs/' : `/docs/${topic}/`;
        assert.ok(html.includes(`href="${url}" hreflang="en">${locale.ui['docs.' + topic]}</a>`), code);
    }

    // The structured data must describe this page in this language.
    const ld = JSON.parse(html.match(/application\/ld\+json">([\s\S]*?)<\/script>/)[1]);
    const app = ld['@graph'].find((node) => node['@type'] === 'WebApplication');
    assert.equal(app.inLanguage, locale.htmlLang, `${code}: JSON-LD inLanguage disagrees with the page`);
    assert.equal(app.url, urlFor(code), `${code}: JSON-LD url disagrees with the canonical`);

    // A hreflang cluster only counts if every page lists every page, itself included.
    if (site.locales.length > 1) {
        for (const other of site.locales) {
            const lang = localeFile(other).htmlLang;
            assert.ok(
                html.includes(`hreflang="${lang}" href="${urlFor(other)}"`),
                `${code}: hreflang cluster is missing ${other}`
            );
        }
        assert.ok(html.includes('hreflang="x-default"'), `${code}: x-default is missing`);
    }
}

// robots.txt must not block what the crawler needs to render the page. The app is
// client-rendered: block /src/ or /dist/ and Google sees an empty <div id="root">.
{
    const robots = read('robots.txt');
    assert.ok(robots.includes(`Sitemap: ${site.baseUrl}/sitemap.xml`), 'robots.txt must advertise the sitemap');
    for (const critical of ['/src/', '/dist/', '/libs/', '/assets/', '/config/']) {
        assert.equal(
            robots.includes(`Disallow: ${critical}`), false,
            `robots.txt disallows ${critical}, which the page needs in order to render for a crawler`
        );
    }
}

// The sitemap must list every locale exactly once.
{
    const sitemap = read('sitemap.xml');
    for (const code of site.locales) {
        const loc = `<loc>${urlFor(code)}</loc>`;
        assert.equal(sitemap.split(loc).length - 1, 1, `sitemap.xml must list ${urlFor(code)} exactly once`);
    }
    // The sitemap also carries the documentation pages, which are not locales and have
    // no hreflang cluster of their own. Count them from doc/ rather than hard-coding a
    // number, so adding a document does not fail this for the wrong reason.
    const docCount = readdirSync(path.join(ROOT, 'doc')).filter((f) => f.endsWith('.md')).length;
    assert.equal(
        (sitemap.match(/<url>/g) || []).length, site.locales.length + docCount + site.locales.length * guideSlugs.length,
        'sitemap.xml must cover locales, documentation and guides exactly once'
    );
}

// Only languages with a complete page belong in its alternate links and menu.
for (const slug of ['encrypted-file-transfer', 'video-call-without-registration', 'securebit-vs-signal', 'securebit-vs-telegram', 'securebit-vs-whatsapp']) {
    for (const code of site.locales) {
        const prefix = code === 'en' ? '' : code + '/';
        const url = urlFor(code) + slug + '/';
        const html = read(prefix + slug + '/index.html');
        assert.ok(read('sitemap.xml').includes(`<loc>${url}</loc>`));
        assert.ok(read(prefix + 'encrypted-chat/index.html').includes(`href="/${prefix}${slug}/"`));
        assert.ok(html.includes(`rel="canonical" href="${url}"`));
        assert.equal((html.match(/data-lang="/g) || []).length, site.locales.length);
        assert.equal((html.match(/<link rel="alternate"/g) || []).length, site.locales.length + 1);
        for (const lang of site.locales) {
            assert.ok(html.includes(`hreflang="${localeFile(lang).htmlLang}" href="${urlFor(lang)}${slug}/"`));
        }
        assert.equal((html.match(/<h1>/g) || []).length, 1);
        assert.equal((html.match(/<details>/g) || []).length, 3);
        assert.doesNotMatch(html, /undefined|noindex|src="\/dist\//);
        if (slug.startsWith('securebit-vs-')) {
            assert.ok(!html.includes('class="profiles"'));
            if (slug.endsWith('telegram')) {
                assert.equal((html.match(/name="group-route"/g) || []).length, 2, url);
                assert.equal((html.match(/scope="row"/g) || []).length, 6, url);
                assert.equal((html.match(/class="preview"/g) || []).length, 3, url);
                assert.ok(html.includes('telegram.org/faq#calls-voice-chats-and-live-streams'), url);
            }
            if (slug.endsWith('whatsapp')) {
                assert.equal((html.match(/name="messenger"/g) || []).length, 2, url);
                assert.equal((html.match(/scope="row"/g) || []).length, 5, url);
                assert.equal((html.match(/class="preview"/g) || []).length, 3, url);
                assert.ok(html.includes('faq.whatsapp.com/658755553162769/'), url);
            }
            if (slug.endsWith('signal')) {
                assert.equal((html.match(/scope="row"/g) || []).length, 6, url);
                assert.equal((html.match(/class="card lane"/g) || []).length, 2, url);
                assert.ok(html.includes('11197884108826-Phone-Numberless-Registration'), url);
                assert.equal((html.match(/name="situation"/g) || []).length, 3);
                for (let i = 0; i < 3; i++) {
                    assert.ok(html.includes(`aria-controls="case-${i}"`));
                    assert.ok(html.includes(`<section id="case-${i}">`));
                }
            }
            assert.ok(html.includes('class="sources"'));
        }
    }
}

// Standalone guides must work without React and lead back to the messenger.
{
    const sitemap = read('sitemap.xml');
    const titles = new Set();
    const descriptions = new Set();
    const version = JSON.parse(read('meta.json')).version;
    for (const code of site.locales) {
        const prefix = code === site.defaultLocale ? '' : code + '/';
        const home = read(pageFor(code));
        for (const term of ['SB3', 'ML-KEM-1024', 'ML-DSA-87', 'SFrame']) {
            assert.ok(home.includes(term), code + ' missing ' + term);
        }
        assert.match(home, /<meta name="description" content="[^"]*SB3/, code);
        const footer = home.match(/<footer>([\s\S]*?)<\/footer>/)?.[1];
        assert.ok(footer && !footer.includes('<details'), code + ' landing links must be visible');
        assert.ok(footer.includes(localeFile(code).ui['guides.compare']), code);
        for (const slug of guideSlugs) {
            const file = `${prefix}${slug}/index.html`;
            const html = read(file);
            assert.ok(html.includes('<header class="sb-public">'));
            assert.ok(html.includes('src="/src/scripts/public-header.js?v='));
            assert.ok(html.includes('href="/src/styles/public-header.css?v='));
            assert.ok(html.includes(`href="/fr/${slug}/" data-lang="fr"`));
            const url = `${site.baseUrl}/${prefix}${slug}/`;
            assert.equal(sitemap.split(`<loc>${url}</loc>`).length, 2, file);
            assert.ok(footer.includes(`href="/${prefix}${slug}/"`), file);
            assert.ok(html.includes(`rel="canonical" href="${url}"`), file);
            assert.ok(html.includes(`property="og:url" content="${url}"`), file);
            assert.ok(html.includes(`/src/styles/theme.css?v=${version}`), file);
            assert.equal((html.match(/<h1>/g) || []).length, 1, file);
            assert.equal((html.match(/<details>/g) || []).length, 3, file);
            assert.ok(html.includes(`class="button" href="/${prefix}"`), file);
            assert.doesNotMatch(html, /noindex|src="\/dist\/|BUILD_VERSION|undefined/);
            const schema = JSON.parse(html.match(/application\/ld\+json">([\s\S]*?)<\/script>/)[1]);
            assert.equal(schema.mainEntityOfPage, url, file);
            assert.equal(schema.mentions.name, 'SecureBit SB3', file);
            const faq = html.match(/<section class="wrap faq"[^>]*>([\s\S]*?)<\/section>/)?.[1];
            assert.ok(faq?.includes('SB3'), file);
            assert.doesNotMatch(html, /SB(?:1|2):|SBQ2/, file);
            if (slug === 'video-call-without-registration' || slug === 'chat-without-registration') {
                assert.ok(html.includes('SB3:01:'), file);
            }
            if (slug === 'video-call-without-registration') assert.ok(faq.includes('SFrame'), file);
            if (slug === 'chat-without-registration' || slug === 'p2p-chat') {
                const main = html.match(/<main[^>]*>([\s\S]*?)<\/main>/)[1].replace(/<[^>]*>/g, '');
                const minutes = /(?:10|۱۰|עשר)\s*(?:min|мин|хв|دق|دقیق|דק|मिनट|분|منٹ|分钟)/iu;
                assert.match(main, minutes, file);
                assert.doesNotMatch(main, /(?:30|۳۰|٣٠|३०|三十)\s*(?:min|мин|хв|دق|דק|मिनट|분|منٹ|分钟)/iu, file);
            }
            assert.equal(schema.inLanguage, localeFile(code).htmlLang, file);
            assert.ok(html.includes(`dir="${localeFile(code).dir}"`), file);
            assert.ok(html.includes(`hreflang="x-default" href="${site.baseUrl}/${slug}/"`), file);
            const entry = sitemap.split(`<loc>${url}</loc>`)[1].split('</url>')[0];
            for (const lang of site.locales) {
                const link = `hreflang="${localeFile(lang).htmlLang}" href="${urlFor(lang)}${slug}/"`;
                assert.ok(html.includes(link) && entry.includes(link), link);
            }
            const title = html.match(/<title>(.+?)<\/title>/)[1];
            const description = html.match(/name="description" content="(.+?)"/)[1];
            assert.ok(!titles.has(title) && !descriptions.has(description), file);
            titles.add(title);
            descriptions.add(description);
            for (const other of guideSlugs.filter(key => key !== slug)) {
                assert.ok(html.includes(`href="/${prefix}${other}/"`), file);
            }
            for (const [, target] of html.matchAll(/href="(\/docs\/[^"]*)"/g)) {
                assert.ok(existsSync(path.join(ROOT, target, 'index.html')), target);
            }
        }
    }
}

// Check the distinctive content of each layout in every available translation.
const layouts = {
    'encrypted-chat': 'class="hero vault"',
    'chat-without-registration': 'class="wrap exchange"',
    'p2p-chat': 'name="route"',
    'chat-without-phone-number': 'class="hero vault album"',
    'encrypted-file-transfer': 'class="sizes"',
    'video-call-without-registration': 'class="wrap conversation"',
    'securebit-vs-signal': 'class="hero vault guest"',
    'securebit-vs-telegram': 'name="group-route"',
    'securebit-vs-whatsapp': 'name="messenger"'
};
// Keep the invitation walkthrough on its own page. Catch accidental reuse of
// full paragraphs across topics without constraining shared navigation or headings.
for (const code of site.locales) {
    const seen = new Map();
    const prefix = code === site.defaultLocale ? '' : code + '/';
    for (const [slug, marker] of Object.entries(layouts)) {
        const file = prefix + slug + '/index.html';
        if (!existsSync(path.join(ROOT, file))) continue;
        const html = read(file);
        const article = html.match(/<main>([\s\S]*?)<\/main>/)?.[1];
        assert.ok(article?.includes(marker), file);
        assert.doesNotMatch(article, /class="wrap platforms"|class="handoff"|Где работает SecureBit|Файл принят/, file);
        const footer = html.match(/<footer class="sbf" id="guides">([\s\S]*?)<\/footer>/)?.[1];
        assert.ok(footer && !footer.includes('<details'), file);
        assert.equal((footer.match(/aria-current="page"/g) || []).length, 1, file);
        assert.ok(footer.includes(`href="/${prefix}${slug}/" aria-current="page"`), file);
        assert.ok(footer.includes(`class="sbf-open" href="/${prefix}"`), file);
        assert.equal((footer.match(/<path /g) || []).length, 2, file);
        assert.doesNotMatch(footer, /<text |<img/, file);
        assert.doesNotMatch(article.replace(/<[^>]*>/g, ''), /--|[–—]/, file);
        assert.ok(html.includes('/src/styles/public-footer.css?v='), file);
        assert.ok(html.includes('/src/styles/public-faq.css?v='), file);
        assert.equal((article.match(/<details><summary>/g) || []).length, 3, file);
        if (slug === 'encrypted-chat') {
            assert.equal((article.match(/name="sample"/g) || []).length, 2, file);
            assert.ok(article.includes('type="reset"'), file);
            assert.equal((article.match(/class="art"/g) || []).length, 3, file);
            for (const last of ['3', '8']) assert.ok(article.includes(`aria-label="4 8 2 7 1 6 ${last}"`), file);
        }
        if (slug === 'encrypted-file-transfer') {
            assert.equal((article.match(/name="file-example"/g) || []).length, 4, file);
            assert.equal((article.match(/class="card size"/g) || []).length, 4, file);
            assert.equal((article.match(/class="preview"/g) || []).length, 3, file);
            assert.doesNotMatch(article, /type="file"/);
            for (const [i, status] of ['pass','fail','pass','fail'].entries()) {
                assert.ok(article.includes(`id="result-${i}" class="verdict ${status}"`), file);
            }
        }
        if (slug === 'p2p-chat') {
            assert.equal((article.match(/name="route"/g) || []).length, 3, file);
            assert.equal((article.match(/scope="row"/g) || []).length, 5, file);
            assert.equal((article.match(/class="bar"/g) || []).length, 3, file);
            assert.ok(article.includes('href="/docs/configuration/"'), file);
        }
        if (slug === 'chat-without-phone-number') {
            assert.equal((article.match(/type="checkbox"/g) || []).length, 4, file);
            assert.equal((article.match(/class="art"/g) || []).length, 3, file);
            assert.ok(article.includes('type="reset"') && article.includes('href="/docs/use-policy/"'), file);
        }
        if (slug === 'video-call-without-registration') {
            assert.equal((article.match(/name="stage"/g) || []).length, 3, file);
            for (let i = 0; i < 3; i++) {
                assert.ok(article.includes(`aria-controls="stage-${i}"`), file);
                assert.ok(article.includes(`id="stage-${i}"`), file);
            }
            assert.equal((article.match(/<blockquote>/g) || []).length, 3, file);
            assert.ok(article.includes('href="/docs/calls/"'), file);
        }
        if (slug === 'chat-without-registration') {
            assert.doesNotMatch(article, /<form|<input/);
            assert.equal((article.match(/class="preview"/g) || []).length, 3, file);
            assert.ok(article.includes('href="#how"') && article.includes('id="how"'), file);
            assert.ok(article.includes('<blockquote>'), file);
            assert.ok(article.includes(`href="${code === 'en' ? '' : '/' + code}/encrypted-chat/"`), file);
            assert.equal((article.match(/class="bubble /g) || []).length, 4);
            assert.ok(article.includes(localeFile(code).ui['chat.encrypted']));
        }
        assert.ok(article.includes('class="guide-body"'), file);
        const headline = JSON.parse(html.match(/application\/ld\+json">([\s\S]*?)<\/script>/)[1]).headline;
        assert.equal(article.match(/<h1>(.*?)<\/h1>/)[1].replace(/<[^>]*>/g, '').replaceAll('&amp;', '&'), headline, file);
        for (const [, paragraph] of article.matchAll(/<p>([^<]{40,})<\/p>/g)) {
            assert.ok(!seen.has(paragraph), `${file} repeats a paragraph from ${seen.get(paragraph)}`);
            seen.set(paragraph, file);
        }
    }
}

// Every shell must carry the same build stamp. scripts/build-i18n.js fills in ?v= from
// meta.json, but meta.json is regenerated afterwards by post-build.js — which for a
// while re-stamped only the root page, leaving the localized ones pointing at the
// previous build.
{
    const stamps = new Map();
    for (const code of site.locales) {
        const found = [...new Set(read(pageFor(code)).match(/\?v=[0-9A-Z_]+/g) || [])];
        assert.equal(found.length, 1, `${pageFor(code)} carries more than one build stamp: ${found.join(', ')}`);
        stamps.set(code, found[0]);
    }
    const distinct = new Set(stamps.values());
    assert.equal(
        distinct.size, 1,
        `the app shells disagree on the build stamp: ${[...stamps].map(([c, v]) => `${c}=${v}`).join(', ')}`
    );
    const meta = JSON.parse(read('meta.json'));
    assert.equal([...distinct][0], `?v=${meta.version}`, 'the shells are stamped with a version other than meta.json');
}

// Every key a component asks for must exist, and every key defined must be asked for.
// A typo in t('community.titel') renders the key itself on the page — visible, but only
// to whoever happens to look; and a string nobody uses is a string a translator pays to
// translate. Only files that actually import the module are scanned, so an unrelated
// local function called t() cannot be mistaken for a lookup.
{
    // Match the module however it is reached — app.jsx sits a level up from the
    // components and imports it by a shorter path.
    const sources = execFileSync('grep', ['-rlE', "from '[^']*i18n/index\\.js'", path.join(ROOT, 'src')], {
        encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'],
    }).trim().split('\n').filter(Boolean);

    const used = new Set();
    // Keys built from a template literal — t(`roadmap.${d.k}.title`) — cannot be read
    // literally, so each becomes a pattern and any defined key it matches counts as used.
    const patterns = [];
    for (const file of sources) {
        const text = readFileSync(file, 'utf8');
        for (const match of text.matchAll(/\bt(?:List)?\(\s*['"]([^'"]+)['"]/g)) used.add(match[1]);
        for (const match of text.matchAll(/\bt(?:List)?\(\s*`([^`]+)`/g)) {
            const source = match[1]
                .split(/\$\{[^}]*\}/)
                .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
                .join('.+');   // a key built from a variable may itself contain dots
            patterns.push(new RegExp(`^${source}$`));
        }
    }

    // These dictionaries are the SHARED source for two clients: this one and the
    // Tauri desktop client, which lives in a separate repository and is not
    // scanned here. Its keys are therefore unused *by this scan* and always
    // will be — that is the cost of one dictionary rather than two drifting
    // ones, not a defect to fix by deleting them.
    //
    // The exemption is deliberately narrow: the `desktop.` prefix, plus the
    // message-lifetime labels below by exact name. Anything else that stops
    // being used still fails, which is the point of the check.
    const CONSUMED_BY_DESKTOP = new Set([
        'msg.after5s', 'msg.after15s', 'msg.after30s', 'msg.after1m',
        'msg.sec30', 'msg.min5', 'msg.hour1',
    ]);
    const belongsToDesktop = (key) => key.startsWith('desktop.') || CONSUMED_BY_DESKTOP.has(key);

    const defined = new Set(Object.keys(JSON.parse(read(`locales/${site.defaultLocale}.json`)).ui || {}));
    const isUsed = (key) => used.has(key) || belongsToDesktop(key) || patterns.some((re) => re.test(key));
    const missing = [...used].filter((key) => !defined.has(key)).sort();
    const unused = [...defined].filter((key) => !isUsed(key)).sort();

    assert.deepEqual(missing, [],
        `these keys are used but not defined in locales/${site.defaultLocale}.json — they would render as the key itself`);
    assert.deepEqual(unused, [],
        `these keys are defined but never used — remove them rather than have them translated`);
    assert.ok(used.size > 0, 'the scan found no t() calls at all, which means it is not scanning anything');
    // If the desktop client ever stops sharing these dictionaries, the exemption
    // above turns into a hiding place for dead strings. This fails when that
    // day comes, instead of letting them accumulate unnoticed.
    assert.ok(
        [...defined].some(belongsToDesktop),
        'no desktop-owned keys are defined any more — drop CONSUMED_BY_DESKTOP and the desktop. exemption'
    );
    assert.ok(patterns.length > 0, 'no template-literal keys were found — the dynamic-key scan is not working');
}

// Every locale must define exactly the same keys, or a language silently falls back to
// English in the places its translator missed.
for (const code of site.locales) {
    const base = Object.keys(JSON.parse(read(`locales/${site.defaultLocale}.json`)).ui || {}).sort();
    const theirs = Object.keys(JSON.parse(read(`locales/${code}.json`)).ui || {}).sort();
    assert.deepEqual(theirs, base, `locales/${code}.json does not define the same ui keys as the default locale`);
}

// Most of what the generator does only becomes visible with a second locale, and a
// half-translated locale is not something to add to the live site just to exercise
// the code. So render a throwaway two-locale site into a temp directory instead.
{
    const tmp = mkdtempSync(path.join(tmpdir(), 'sb-i18n-'));
    const localesDir = path.join(tmp, 'locales');
    const outRoot = path.join(tmp, 'out');
    mkdirSync(localesDir, { recursive: true });
    mkdirSync(outRoot, { recursive: true });

    const en = JSON.parse(read('locales/en.json'));
    const xx = JSON.parse(JSON.stringify(en));
    // Right-to-left on purpose: direction is carried from the locale file all the way
    // into <html dir> and the per-locale manifest, and the throwaway site is where that
    // plumbing can be exercised without a real RTL locale having to be the one under test.
    Object.assign(xx, { htmlLang: 'xx', ogLocale: 'xx_XX', nativeName: 'Test', dir: 'rtl' });
    xx.manifest = { name: 'XX name', short_name: 'XX', description: 'XX description' };
    writeFileSync(path.join(localesDir, 'en.json'), JSON.stringify(en, null, 2));
    writeFileSync(path.join(localesDir, 'xx.json'), JSON.stringify(xx, null, 2));
    writeFileSync(
        path.join(localesDir, 'site.json'),
        JSON.stringify({ ...site, locales: ['en', 'xx'] }, null, 2)
    );

    execFileSync('node', [path.join(ROOT, 'scripts/build-i18n.js')], {
        stdio: 'pipe',
        env: { ...process.env, I18N_LOCALES_DIR: localesDir, I18N_OUT_ROOT: outRoot },
    });

    const at = (rel) => readFileSync(path.join(outRoot, rel), 'utf8');
    const secondary = at('xx/index.html');
    // A new build date alone must not refresh the entire sitemap.
    const statePath = path.join(outRoot, 'scripts/sitemap-state.json');
    const previous = JSON.parse(readFileSync(statePath, 'utf8'));
    for (const page of Object.values(previous)) page.date = '2020-01-01';
    writeFileSync(statePath, JSON.stringify(previous));
    xx.meta.description += ' Changed.';
    writeFileSync(path.join(localesDir, 'xx.json'), JSON.stringify(xx));
    execFileSync('node', [path.join(ROOT, 'scripts/build-i18n.js')], {
        stdio: 'pipe',
        env: { ...process.env, I18N_LOCALES_DIR: localesDir, I18N_OUT_ROOT: outRoot },
    });
    const next = JSON.parse(readFileSync(statePath, 'utf8'));
    for (const [url, page] of Object.entries(next)) {
        assert.equal(page.date !== '2020-01-01', url.endsWith('/xx/'), url);
    }

    const primary = at('index.html');

    // The secondary locale points at itself, not at the default one.
    assert.ok(secondary.includes('<link rel="canonical" href="https://securebit.chat/xx/">'),
        'a secondary locale must be canonical to itself, or Google will not index it');
    assert.match(secondary, /<html lang="xx" dir="rtl">/,
        'the locale\'s writing direction must be on <html>, not applied later by the app');
    assert.match(primary, /<html lang="en" dir="ltr">/,
        'a left-to-right locale must still say so explicitly');

    // hreflang has to be reciprocal: both pages list both locales plus x-default.
    for (const page of [primary, secondary]) {
        assert.ok(page.includes('hreflang="en" href="https://securebit.chat/"'));
        assert.ok(page.includes('hreflang="xx" href="https://securebit.chat/xx/"'));
        assert.ok(page.includes('hreflang="x-default" href="https://securebit.chat/"'));
    }
    assert.ok(secondary.includes('<meta property="og:locale:alternate" content="en_US">'));

    // Every page must carry its own text inside <div id="root">, not just metadata
    // around an empty div. This is the whole reason the locales have separate URLs:
    // pages that differ only in <meta> gave Google nothing to prefer, and eleven of
    // the thirteen were never shown to anyone. React empties the container on mount,
    // so the only contract to keep is that the strings come from the locale file.
    for (const [page, name] of [[primary, 'en'], [secondary, 'xx']]) {
        const shell = page.slice(page.indexOf('<div id="root">'), page.indexOf('</body>'));
        const heading = shell.match(/<h1>([\s\S]*?)<\/h1>/);
        assert.ok(heading, `${name}: the prerendered landing must carry an <h1>`);
        assert.ok(heading[1].includes(en.ui['hero.headlineTop']),
            `${name}: the <h1> must be the locale's own headline, not a placeholder`);
        assert.ok(shell.includes(en.ui['unique.heading']), `${name}: lost the feature section`);
        assert.ok(shell.includes(en.ui['roadmap.heading']), `${name}: lost the roadmap section`);
        assert.ok(!/\{\{|undefined|\[object /.test(shell),
            `${name}: the prerendered landing leaked an unresolved value`);

        // The loading mark is independent of the localized landing columns.
        assert.doesNotMatch(shell, /\.sb-pre\s*\{[^}]*display:\s*none/);
        assert.ok(shell.indexOf('class="sb-boot"') < shell.indexOf('class="sb-pre"'));
        assert.match(shell, /\.sb-boot\{position:fixed;inset:0;[^}]*align-items:center;justify-content:center/);
        assert.ok(shell.includes('class="sb-boot"'), `${name}: no loading mark before the app mounts`);
        assert.match(shell, /<div class="sb-boot"[^>]*>\s*<svg/,
            `${name}: the loading mark must be inline SVG, not a fetched image`);
        assert.ok(shell.includes('.sb-boot{display:none}'),
            `${name}: the loading mark must give way to the text block when there is no JavaScript`);
    }

    // Nothing on a subdirectory page may use a relative asset path: "src/app.js" from
    // /xx/ resolves to /xx/src/app.js and 404s. CSP forbids <base>, so absolute is the
    // only option available.
    const relative = [...secondary.matchAll(/\b(?:src|href)="(?!https?:|data:|#|\/)([^"]+)"/g)];
    assert.deepEqual(relative.map((m) => m[1]), [],
        'subdirectory pages must reference every asset with a root-absolute path');

    // The locale needs its own manifest: the root one resolves "./" against itself.
    assert.ok(secondary.includes('<link rel="manifest" href="/xx/manifest.json">'));
    const manifest = JSON.parse(at('xx/manifest.json'));
    assert.equal(manifest.lang, 'xx');
    assert.equal(manifest.dir, 'rtl', 'an installed RTL locale must launch right-to-left');
    assert.equal(manifest.start_url, '/xx/', 'an installed locale must launch into its own page');
    assert.equal(manifest.scope, '/', 'scope must still cover the whole site');
    assert.equal(manifest.name, 'XX name', 'manifest name should come from the locale file');
    for (const icon of manifest.icons) {
        assert.ok(icon.src.startsWith('/'), `manifest icon ${icon.src} would resolve under /xx/`);
    }

    // The Service Worker caches by exact path, so it needs the locale list stamped in;
    // without it a localized page has no shell to fall back to when offline.
    const sw = at('sw.js');
    assert.ok(sw.includes("const SW_LOCALES = ['xx'];"),
        'scripts/build-i18n.js must stamp the secondary locales into sw.js');
    assert.ok(sw.includes('LOCALE_SHELLS'), 'sw.js lost the localized-shell wiring');

    // Neither served config may answer an unknown address with the app shell. Doing so
    // returns 200 OK for every typo and every scanner probe, which is how an infinite
    // URL space becomes indexable pages and Search Console fills with soft 404s. These
    // read the repo's own configs, not the throwaway render: the locale list is no
    // longer stamped into them, because try_files and mod_dir resolve /xx/ on their own.
    const nginx = readFileSync(path.join(ROOT, 'deploy/nginx.conf'), 'utf8');
    assert.match(nginx, /listen\s+8080 default_server;[^{}]*absolute_redirect off;/,
        'directory redirects must preserve the public scheme and port behind Fly');
    assert.ok(nginx.includes('try_files $uri $uri/ =404;'),
        'nginx.conf must refuse unknown paths, not fall back to the app shell');
    assert.ok(nginx.includes('error_page 404 /404.html;'), 'nginx.conf lost its 404 page');

    // Every app shell must land in the no-cache group. The patterns here were once
    // anchored at the root only (~^/index\.html$, ~^/$), so /de/ and /ru/index.html
    // fell through to the one-year immutable default and a visitor who opened a
    // localized page was frozen on that build — new releases could not reach them.
    // Read the map rather than the source line, so the assertion is about behaviour.
    {
        const block = nginx.match(/map \$uri \$sb_cache \{([\s\S]*?)\n    \}/);
        assert.ok(block, 'nginx.conf lost the $sb_cache map');
        // A map key is either bare or double-quoted; a regex containing { or } has to
        // be quoted, because nginx otherwise reads the brace as the start of a block
        // and refuses to boot. That failure is invisible until deploy, so pin it here.
        const entries = [...block[1].matchAll(/^\s*(?:"([^"]+)"|(\S+))\s+"([^"]*)";/gm)]
            .map((m) => ({ key: m[1] ?? m[2], quoted: m[1] !== undefined, value: m[3] }));
        for (const entry of entries) {
            if (/[{}]/.test(entry.key)) {
                assert.ok(entry.quoted,
                    `nginx.conf: ${entry.key} contains a brace and must be quoted, or nginx will not start`);
            }
        }
        const noCache = entries
            .filter((e) => e.key.startsWith('~') && e.value.startsWith('no-cache'))
            .map((e) => new RegExp(e.key.slice(1)));
        const shells = ['/', '/index.html', ...site.locales
            .filter((c) => c !== site.defaultLocale)
            .flatMap((c) => [`/${c}/`, `/${c}/index.html`, `/${c}/manifest.json`])];
        const guides = guideSlugs.flatMap(slug => ['/' + slug, '/' + slug + '/', '/' + slug + '/index.html']);
        for (const shell of [...shells, ...guides, '/ru', '/docs', '/docs/', '/docs/faq', '/docs/faq/', '/docs/faq/index.html', '/404.html', '/manifest.json', '/sw.js', '/meta.json']) {
            assert.ok(noCache.some((re) => re.test(shell)),
                `nginx.conf would cache ${shell} for a year — it must revalidate`);
        }
        // The point of the immutable default is still that static assets keep it.
        // /dist/ is excluded on purpose: those revalidate by design, so that a release
        // is picked up immediately while an unchanged bundle still comes back as a 304.
        for (const asset of ['/assets/tailwind.css', '/logo/icon-192x192.png', '/assets/fonts/inter/inter.css']) {
            assert.equal(noCache.some((re) => re.test(asset)), false,
                `nginx.conf now refuses to cache ${asset}, which should stay immutable`);
        }
    }
    const htaccess = readFileSync(path.join(ROOT, '.htaccess'), 'utf8');
    assert.ok(!/RewriteRule \^\(\.\*\)\$ \/index\.html/.test(htaccess),
        '.htaccess must not rewrite unknown paths to the app shell');
    assert.ok(htaccess.includes('ErrorDocument 404 /404.html'), '.htaccess lost its 404 page');
    assert.ok(existsSync(path.join(ROOT, '404.html')), 'both configs point at a 404.html that must exist');

    // The sitemap must carry the alternates too, not just the URLs.
    const sitemap = at('sitemap.xml');
    // Two locales plus the documentation, which is rendered from the real doc/ and is
    // not part of the throwaway locale fixture.
    const docCount = readdirSync(path.join(ROOT, 'doc')).filter((f) => f.endsWith('.md')).length;
    assert.equal((sitemap.match(/<url>/g) || []).length, 2 + docCount + guideSlugs.length);
    assert.ok(sitemap.includes('<xhtml:link rel="alternate" hreflang="xx" href="https://securebit.chat/xx/"/>'));

    rmSync(tmp, { recursive: true, force: true });
}

console.log('i18n-build.test.mjs: all assertions passed');
