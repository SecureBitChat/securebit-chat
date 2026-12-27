const { esc } = require('./guide-parts');

const icons = [
    '<path d="M5 9v6h4l5 4V5L9 9zM17 9l5 6M22 9l-5 6"/>',
    '<rect x="3" y="7" width="12" height="10" rx="2"/><path d="M15 11l6-3v8l-6-3M3 3l18 18"/>',
    '<path d="M4 18h2M9 18v-4M14 18v-8M19 18V6M3 4l18 16"/>'
];

function tablet(data, ui) {
    const tabs = [data.invite, ui['msg.code'], ui['call.video']];
    const screens = [
        `<span class="mock on">${esc(ui['intro.joinTitle'])}</span>
        <span class="field" dir="ltr">SB2: A7k3…9pQ</span>
        <span class="mock">${esc(ui['handshake.sendAnswerTitle'])}</span>`,
        `<span>${esc(ui['sas.safetyNumber'])}</span>
        <b dir="ltr">482 7163</b><span>${esc(data.readCode)}</span>`,
        `<svg viewBox="0 0 400 234" aria-hidden="true">
            <g fill="rgba(240,137,42,.55)"><circle cx="200" cy="78" r="27"/><path d="M149 162c0-66 102-66 102 0z"/></g>
            <rect x="300" y="14" width="86" height="64" rx="10" fill="var(--sb-surface)" stroke="rgba(var(--sb-ink),.14)"/>
            <g fill="rgba(62,207,142,.6)"><circle cx="343" cy="38" r="10"/><path d="M324 69c0-24 38-24 38 0z"/></g>
        </svg><div class="incoming"><span>${esc(ui['call.incomingVideo'])}</span><span class="mock on">${esc(ui['call.accept'])}</span></div>`
    ];
    return `<div class="demo card">
        <div class="demo-head" id="tablet-title">${esc(data.tablet)}</div>
        <div class="tabs" role="radiogroup" aria-labelledby="tablet-title">
            ${tabs.map((tab,i) => `<label><input type="radio" name="stage" value="${i}" aria-controls="stage-${i}" ${i === 0 ? 'checked' : ''}><span>${i+1}. ${esc(tab)}</span></label>`).join('')}
        </div>
        <div aria-live="polite" aria-atomic="true">
            ${screens.map((html,i) => `<div id="stage-${i}" class="stage">
                <p class="say">${esc(data.steps[i][0])}</p>
                <div class="tablet">${html}</div>
            </div>`).join('')}
        </div>
    </div>`;
}

module.exports = function videoGuide({ data, locale, heading, lead, button, questions, code }) {
    const fixes = [[data.focus, data.paragraphs[0]], ...data.fixes];
    return `<section class="hero vault"><div class="wrap">
        <div>
            <p class="eyebrow">${esc(data.eyebrow)}</p>
            <h1>${heading[0]} <span>${heading[1]}</span></h1>
            ${lead}
            <div class="actions">${button}<a class="secondary" href="/docs/calls/" hreflang="en">${esc(data.reference[1])} <span aria-hidden="true">↗</span></a></div>
            <ul class="facts">${data.facts.map(text => `<li>${esc(text)}</li>`).join('')}</ul>
        </div>
        ${tablet(data, locale.ui)}
    </div></section>
    <section class="wrap conversation" id="how">
        <h2>${esc(data.stepsTitle)}</h2>
        <p class="sub">${esc(data.subtitle)}</p>
        <ol class="guide-body">${data.steps.map(([quote,text],i) => `
            <li class="card"><span class="num">0${i+1}</span><h3>${esc(data.stepTitles[i])}</h3>
                <blockquote>${esc(quote)}</blockquote><p>${esc(text)}</p>
            </li>`).join('')}
        </ol>
    </section>
    <section class="wrap fixes">
        <h2>${esc(data.fixTitle)}</h2>
        <div>${fixes.map(([title,text],i) => `
            <div class="card"><svg viewBox="0 0 24 24" aria-hidden="true">${icons[i]}</svg>
                <h3>${esc(title)}</h3><p>${esc(text)}</p>
            </div>`).join('')}
        </div>
    </section>
    ${questions}
    <p class="setup-link"><a href="/docs/faq/" hreflang="en">${code === 'en' ? 'Read the full FAQ' : esc(locale.ui['docs.faq']) + ' (EN)'} <span aria-hidden="true">↗</span></a></p>`;
};
