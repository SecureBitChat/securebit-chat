/**
 * build-docs.js — renders doc/*.md into real pages under /docs/.
 *
 * The documentation was already written and already good; it just was not on the web.
 * It shipped in the image as raw Markdown, served as application/octet-stream, and
 * robots.txt disallowed /doc/ — so the only text the site owned that answers a real
 * question ("how does SecureBit do key exchange", "what does SAS actually verify")
 * was invisible to search. Meanwhile the site's entire indexable surface was one
 * address repeated in thirteen languages, which is why every category query lands on
 * page three or worse.
 *
 * So each document gets its own URL, its own <title> and description, and a place in
 * the sitemap. The article is static HTML, readable without JavaScript.
 * The raw /doc/*.md files stay disallowed in robots.txt: they are the same text at a
 * second address, and only one of the two should be indexable.
 */

const publicHeader = require('./public-header');
const fs = require('fs');
const path = require('path');
// marked is ESM-only, so it is pulled in with a dynamic import inside build() rather
// than require()d at the top: requiring an ES module works on current Node but only
// behind an ExperimentalWarning, and a release build should not print one.

const ROOT = path.join(__dirname, '..');
const DOC_DIR = path.join(ROOT, 'doc');
const OUT_ROOT = process.env.DOCS_OUT_ROOT || ROOT;

/** README.md is the section's own index, so it owns /docs/ rather than a subdirectory. */
const INDEX_FILE = 'README.md';

const summaries = {
    'README.md': 'Explore how SecureBit.chat connects browsers, protects messages and files, and handles voice and video calls. Find setup guides and technical references.',
    'FAQ.md': 'Learn how to start a private chat, verify a contact and use SecureBit.chat on mobile. Find out what is stored and what encryption cannot protect.',
    'ARCHITECTURE.md': 'Follow a SecureBit.chat session from invitation to WebRTC connection, identity verification, encrypted messaging and disconnection.',
    'CRYPTOGRAPHY.md': 'See how SecureBit.chat derives session keys, verifies contacts with a short authentication string and rotates message keys with the Double Ratchet.',
    'DESCRIPTOR-SBQ2.md': 'Learn how SecureBit.chat encodes WebRTC invitations in QR codes, links and text with the SBQ2 format, including key exchange and decoding rules.',
    'CONFIGURATION.md': 'Build and deploy SecureBit.chat, configure STUN and TURN servers, and choose connection and file transfer settings for your installation.',
    'CALLS.md': 'Learn how SecureBit.chat adds voice and video to a WebRTC session, selects codecs and adapts calls to changing network conditions.',
    'API.md': 'Reference for developers working with the SecureBit.chat WebRTC manager, contact verification methods and encrypted file transfer interfaces.',
    'CONTRIBUTING.md': 'Set up a local SecureBit.chat build, run the test suite and prepare changes for review, including changes to cryptography and networking.',
    'USE-POLICY.md': 'Read the terms for using SecureBit.chat and understand the limits of encrypted communication, device security and identity verification.'
};

/**
 * The one document that is a list of questions. Named explicitly rather than detected
 * from its shape: an earlier version keyed off "has two or more <h2>", which is true of
 * every document here, and shipped ARCHITECTURE.md marked up as a FAQPage. Structured
 * data that describes the page as something it is not is worse than none at all.
 */
const FAQ_FILE = 'FAQ.md';

const REPO = 'https://github.com/SecureBitChat/securebit-chat';
const BASE = 'https://securebit.chat';

const esc = (value) =>
    String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');

/** GitHub-compatible heading slug, so the #anchors already written in the docs resolve. */
const slugify = (text) =>
    text.toLowerCase().trim()
        .replace(/[^\w\s-]/g, '')
        .replace(/\s+/g, '-');

/** ARCHITECTURE.md → architecture. The file name is the URL; nothing else has to agree. */
const slugForFile = (file) => path.basename(file, '.md').toLowerCase();

const urlForFile = (file) => (file === INDEX_FILE ? '/docs/' : `/docs/${slugForFile(file)}/`);

/**
 * The document list, in reading order rather than alphabetical: someone arriving at
 * /docs/ should meet the architecture before the wire format of the invitation.
 */
const ORDER = [
    'README.md',
    'FAQ.md',
    'ARCHITECTURE.md',
    'CRYPTOGRAPHY.md',
    'DESCRIPTOR-SBQ2.md',
    'CONFIGURATION.md',
    'CALLS.md',
    'API.md',
    'CONTRIBUTING.md',
    'USE-POLICY.md',
];

function docFiles() {
    const present = fs.readdirSync(DOC_DIR).filter((f) => f.endsWith('.md'));
    const known = ORDER.filter((f) => present.includes(f));
    // Anything added to doc/ without being listed above still gets a page — it just
    // sorts to the end instead of silently never being published.
    const rest = present.filter((f) => !ORDER.includes(f)).sort();
    return [...known, ...rest];
}

/** Rewrite the links the Markdown was written with into the URLs the site serves. */
function rewriteLinks(html) {
    return html.replace(/href="([^"]+)"/g, (whole, href) => {
        if (/^(https?:|mailto:|#)/.test(href)) return whole;
        // Repository-root files have no page of their own; they belong on GitHub.
        if (href === '../README.md') return `href="${REPO}#readme"`;
        const rootFile = href.match(/^\.\.\/([A-Z0-9._-]+\.md)$/);
        if (rootFile) return `href="${REPO}/blob/main/${rootFile[1]}"`;
        const sibling = href.match(/^\.?\/?([A-Za-z0-9._-]+)\.md(#.*)?$/);
        if (sibling) return `href="${urlForFile(`${sibling[1]}.md`)}${sibling[2] || ''}"`;
        return whole;
    });
}

/** Give every heading below the title an id, so in-page anchors and deep links work. */
function anchorHeadings(html) {
    return html.replace(/<h([2-4])>([\s\S]*?)<\/h\1>/g, (whole, level, inner) => {
        const text = inner.replace(/<[^>]+>/g, '').trim();
        const id = slugify(text);
        if (!id) return whole;
        return `<h${level} id="${esc(id)}">${inner}</h${level}>`;
    });
}

/** Snippet-length summary from the document's own opening paragraph. */
function firstParagraph(html) {
    const match = html.match(/<p>([\s\S]*?)<\/p>/);
    if (!match) return '';
    const text = match[1].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
    if (text.length <= 155) return text;
    const cut = text.slice(0, 155);
    return `${cut.slice(0, cut.lastIndexOf(' ')).replace(/[,;:.]$/, '')}…`;
}

const template = name => fs.readFileSync(path.join(ROOT, 'templates', name), 'utf8');
const layout = template('docs-layout.html').replaceAll('{{repo}}', REPO);
const overview = template('docs-overview.html').replaceAll('{{repo}}', REPO);
const styles = template('docs-overview.css');
const articleStyles = template('docs-article.css');

/**
 * FAQ markup, built from the document's own <h2> questions and the prose under each.
 *
 * Worth being honest about the payoff: Google narrowed FAQ rich results to
 * authoritative government and health sites in 2023, so this is unlikely to change how
 * the page looks in their results. It is still the correct description of what the page
 * is, and it is read by other engines and by the assistants people increasingly ask
 * "which messenger should I use" — which is the traffic this page exists for.
 */
function faqSchema(html, url) {
    const questions = [...html.matchAll(/<h2[^>]*>([\s\S]*?)<\/h2>([\s\S]*?)(?=<h2|$)/g)]
        .map(([, heading, answer]) => ({
            name: heading.replace(/<[^>]+>/g, '').trim(),
            // Answers keep their links and emphasis: schema.org allows a limited set of
            // HTML here, and stripping it would drop the references the answers rely on.
            text: answer.replace(/\s+/g, ' ').trim(),
        }))
        .filter((q) => q.name && q.text);

    if (questions.length < 2) return null;
    return {
        '@context': 'https://schema.org',
        '@type': 'FAQPage',
        url: BASE + url,
        inLanguage: 'en',
        isPartOf: { '@type': 'WebSite', '@id': `${BASE}/#website` },
        publisher: { '@id': `${BASE}/#organization` },
        mainEntity: questions.map((q) => ({
            '@type': 'Question',
            name: q.name,
            acceptedAnswer: { '@type': 'Answer', text: q.text },
        })),
    };
}

function page({ title, description, url, bodyHtml, siblings, schema }) {
    const isOverview = url === urlForFile(INDEX_FILE);
    const next = siblings.find(s => s.url === urlForFile(FAQ_FILE)) || siblings.find(s => s.url !== urlForFile(INDEX_FILE));
    const article = url === urlForFile(FAQ_FILE) ? bodyHtml :
        bodyHtml.split(/(?=<h2 id=")/).map((section, i) =>
            i ? `<section class="chapter">${section.trim()}</section>` : section
        ).join('\n');
    const inner = isOverview ? overview : `
    <article class="doc">
        <a class="eyebrow" href="/docs/">Documentation</a>
${article}
    </article>
    <div class="cta">
        <a class="inl" href="/docs/">All documentation</a>
        <a class="btn" href="${next.url}">${next.url === urlForFile(FAQ_FILE) ? 'Open FAQ' : esc(next.title)} →</a>
    </div>`;
    const content = layout
        .replace(`href="${url}"`, `class="on" aria-current="page" href="${url}"`)
        .replace('{{content}}', () => inner);

    return `<!DOCTYPE html>
<!-- Generated by scripts/build-docs.js from doc/*.md. Edits here are overwritten;
     ${isOverview ? 'edit templates/docs-overview.* instead.' : 'change the Markdown instead.'} -->
<html lang="en" dir="ltr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; font-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; upgrade-insecure-requests;">
    <meta http-equiv="X-Content-Type-Options" content="nosniff">
    <meta http-equiv="Referrer-Policy" content="strict-origin-when-cross-origin">
    <title>${esc(title)} - SecureBit.chat</title>
    <meta name="description" content="${esc(description)}">
    <meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1">
    <link rel="canonical" href="${BASE}${url}">
    <link rel="icon" type="image/x-icon" href="/logo/favicon.ico">
    <meta property="og:site_name" content="SecureBit.chat">
    <meta property="og:title" content="${esc(title)} - SecureBit.chat">
    <meta property="og:description" content="${esc(description)}">
    <meta property="og:url" content="${BASE}${url}">
    <meta property="og:type" content="article">
    <meta property="og:locale" content="en_US">
    <meta property="og:image" content="${BASE}/assets/social-card.png">
    <meta name="twitter:card" content="summary_large_image">
    <meta name="twitter:title" content="${esc(title)} - SecureBit.chat">
    <meta name="twitter:description" content="${esc(description)}">
    <meta name="twitter:image" content="${BASE}/assets/social-card.png">
    <script type="application/ld+json">
${JSON.stringify(schema, null, 2)}
    </script>
    ${publicHeader.assets(require('../meta.json').version)}
    <style>${styles}${isOverview ? '' : articleStyles}    </style>
    ${url === urlForFile(FAQ_FILE) ? `<link rel="stylesheet" href="/src/styles/public-faq.css?v=${require('../meta.json').version}">
    <script defer src="/src/scripts/faq-anchor.js?v=${require('../meta.json').version}"></script>` : ''}
</head>
<body>
    ${publicHeader.header()}
${content}
</body>
</html>
`;
}

/**
 * Public URLs and titles of the documentation. Deliberately free of marked, so that
 * build-i18n.js can require this module for the sitemap without pulling a Markdown
 * parser — and without being async — just to learn a list of paths.
 */
function docPages() {
    return docFiles().map((file) => {
        const markdown = fs.readFileSync(path.join(DOC_DIR, file), 'utf8');
        const heading = markdown.match(/^#\s+(.+?)\s*$/m);
        return {
            file,
            summary: summaries[file],
            url: urlForFile(file),
            title: heading ? heading[1] : path.basename(file, '.md'),
        };
    });
}

async function build() {
    const { marked } = await import('marked');
    const pages = docPages();
    const written = [];

    for (const entry of pages) {
        const markdown = fs.readFileSync(path.join(DOC_DIR, entry.file), 'utf8');
        let html = marked.parse(markdown);
        html = anchorHeadings(rewriteLinks(html));
        // Wide tables must scroll inside their own box; 129 table rows across these
        // documents would otherwise make the page itself scroll sideways on a phone.
        html = html.replace(/<table>[\s\S]*?<\/table>/g, (t) => `<div class="tablewrap">${t}</div>`);

        // Keep the original headings and answers for structured data.
        const article = entry.file === FAQ_FILE ? html.replace(/<h2[\s\S]*$/, sections =>
            '<div class="faq">' + sections.replace(/<h2 id="([^"]+)">([\s\S]*?)<\/h2>([\s\S]*?)(?=<h2|$)/g,
                '<details id="$1"><summary><h2>$2</h2></summary>$3</details>') + '</div>') : html;
        const body = article
            .split('\n')
            .map((line) => (line ? `        ${line}` : line))
            .join('\n');

        const dest = entry.file === INDEX_FILE
            ? path.join(OUT_ROOT, 'docs', 'index.html')
            : path.join(OUT_ROOT, 'docs', slugForFile(entry.file), 'index.html');

        fs.mkdirSync(path.dirname(dest), { recursive: true });
        const description = entry.summary || firstParagraph(html)
            || `${entry.title} — SecureBit.chat technical documentation.`;

        fs.writeFileSync(dest, page({
            title: entry.title,
            description,
            url: entry.url,
            bodyHtml: body,
            siblings: pages.filter((p) => p.url !== entry.url),
            schema: (entry.file === FAQ_FILE && faqSchema(html, entry.url)) || {
                '@context': 'https://schema.org',
                '@type': 'TechArticle',
                headline: entry.title,
                description,
                url: BASE + entry.url,
                inLanguage: 'en',
                isPartOf: { '@type': 'WebSite', '@id': `${BASE}/#website` },
                publisher: { '@id': `${BASE}/#organization` },
            },
        }).replace(/[ \t]+$/gm, ''), 'utf8');
        written.push(path.relative(OUT_ROOT, dest));
    }

    return written;
}

async function main() {
    console.log('📄 Generating documentation pages...');
    for (const file of await build()) console.log(`   ✅ ${file}`);
    console.log('✅ documentation page generation completed');
}

if (require.main === module) {
    main().catch((error) => {
        console.error('❌ docs build failed:', error.message);
        process.exit(1);
    });
}

module.exports = { docPages, urlForFile, slugify, build };
