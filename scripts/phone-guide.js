const { privacy } = require('./guide-art');
const { esc } = require('./guide-parts');

function checklist(data, ui) {
    // Keep the fictional address as plain text when served through Cloudflare.
    const values = ['you<span>@</span>company.example', '+1 202 555 0134', '48.2082° N, 16.3738° E', esc(data.badge)];
    return `<form class="demo card" aria-labelledby="demo-title" autocomplete="off">
        <div class="demo-head"><span id="demo-title">${esc(data.question)}</span>
            <button type="reset">${esc(ui['qrScan.reset'])}</button>
        </div>
        <p class="hint">${esc(data.hint)}</p>
        ${data.fields.map((field,i) => `<label class="leak">
            <input type="checkbox">
            <span><small>${esc(field)}</small><b dir="${i === 3 ? 'auto' : 'ltr'}">${values[i]}</b></span>
            <strong aria-hidden="true"><span>${esc(data.remove)}</span><span>${esc(data.removed)}</span></strong>
        </label>`).join('')}
        <div role="status"><p class="result">${esc(data.ip)}</p></div>
    </form>`;
}

module.exports = function phoneGuide({ data, heading, lead, button, questions, locale, code }) {
    return `<section class="hero vault album"><div class="wrap">
        <div>
            <p class="eyebrow">${esc(data.eyebrow)}</p>
            <h1>${heading[0]} <span>${heading[1]}</span></h1>
            ${lead}
            <div class="actions">${button}<a class="secondary" href="#leaks">${esc(data.cta)}</a></div>
            <ul class="facts">${data.facts.map(text => `<li>${esc(text)}</li>`).join('')}</ul>
        </div>
        ${checklist(data, locale.ui)}
    </div></section>
    <section class="wrap" id="leaks">
        <h2>${esc(data.stepsTitle)}</h2><p class="sub">${esc(data.subtitle)}</p>
        <ol class="guide-body">${data.steps.map(([title,text],i) => `
            <li class="card">${privacy[i]}<span class="num">0${i+1}</span>
                <h3>${esc(title)}</h3><p>${esc(text)}</p>
            </li>`).join('')}
        </ol>
    </section>
    <section class="wrap"><div class="card split">
        <div><h2>${esc(data.focus)}</h2><p>${esc(data.paragraphs[0])}</p></div>
        <div><p class="eyebrow">${esc(data.limit)}</p><p>${esc(data.paragraphs[1])}</p>
            <a href="/docs/use-policy/" hreflang="en">${esc(data.policy)}${code === 'en' ? '' : ' (EN)'} ↗</a>
        </div>
    </div></section>
    ${questions}`;
};
