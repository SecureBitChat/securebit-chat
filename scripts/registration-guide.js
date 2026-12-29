const { esc, dialogue } = require('./guide-parts');

function previews(ui) {
    const label = (key, accent = false) =>
        `<span class="mock${accent ? ' on' : ''}">${esc(ui[key])}</span>`;
    const field = content => `<span class="field">${content}</span>`;
    const invitation = field('<bdi dir="ltr">SB3:01:Ag…9pQ</bdi>');
    return [
        label('intro.createCta', true) + invitation,
        label('intro.joinTitle') + invitation + label('intro.connect', true),
        field(esc(ui['handshake.sendAnswerTitle'])) + label('sas.makeSure')
    ];
}

module.exports = function registration({ data, code, locale, home, heading, lead, button, questions }) {
    const screens = previews(locale.ui);
    return `<section class="hero"><div class="wrap exchange">
        <p class="eyebrow">${esc(data.eyebrow)}</p>
        <h1>${heading[0]} <span>${heading[1]}</span></h1>
        ${lead}
        <div class="actions">${button}<a class="secondary" href="#how">${esc(data.how)}</a></div>
        <ul class="facts">${data.facts.map(text => `<li>${esc(text)}</li>`).join('')}</ul>
    </div></section>
    <section class="wrap walkthrough" id="how">
        <h2>${esc(data.stepsTitle)}</h2>
        <p class="sub">${esc(data.subtitle)}</p>
        <ol class="guide-body">
            ${data.steps.map(([title, text], i) => `<li>
                <div><span class="num"><bdi>0${i+1}</bdi> · ${esc(data.roles[i])}</span>
                    <h3>${esc(title)}</h3><p>${esc(text)}${i === 2 ? ` <a href="${home}encrypted-chat/">${esc(data.safety)}</a>` : ''}</p>
                </div>
                <div class="preview" aria-hidden="true">${screens[i]}</div>
            </li>`).join('')}
        </ol>
    </section>
    <div class="wrap invitation">
        <aside>
            <h2>${esc(data.focus)}</h2>
            <blockquote>${esc(data.paragraphs[0])}</blockquote>
            <small>${esc(data.hint)}</small>
            <p>${esc(data.paragraphs[1])}</p>
        </aside>
        ${dialogue(code, locale.ui)}
    </div>
    ${questions}
    <p class="setup-link"><a href="/docs/faq/" hreflang="en">${esc(data.reference[1])} <span aria-hidden="true">↗</span></a></p>`;
};
