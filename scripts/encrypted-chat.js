const { checks } = require('./guide-art');
const { esc } = require('./guide-parts');

// Both screens stay fixed. Answering only reveals the mismatch.
function screen(who, last) {
    const digits = '482716' + last;
    return `<div class="screen">
        <span class="who">${esc(who)}</span>
        <div class="code" dir="ltr" role="img" aria-label="${digits.split('').join(' ')}">
            ${[...digits].map(digit => `<i aria-hidden="true">${digit}</i>`).join('')}
        </div>
    </div>`;
}

function example(data, ui) {
    return `<form class="demo card" aria-labelledby="example-title" autocomplete="off">
        <div class="demo-head"><span id="example-title">${esc(data.sample)}</span>
            <button type="reset">${esc(ui['qrScan.reset'])}</button>
        </div>
        <div class="screens">${screen(ui['sasv.you'], '3')}${screen(ui['sasv.peer'], '8')}</div>
        <p class="ask" id="question">${esc(data.ask)}</p>
        <div class="choice" role="radiogroup" aria-labelledby="question">
            ${data.options.map((text,i) => `<label><input type="radio" name="sample" value="${i ? 'no' : 'yes'}"><span>${esc(text)}</span></label>`).join('')}
        </div>
        <div role="status" aria-atomic="true">
            ${[data.wrong, data.correct].map(([title, body], i) => `<div class="result ${i ? 'correct' : 'wrong'}"><b>${esc(title)}</b> ${esc(body)}</div>`).join('')}
        </div>
    </form>`;
}

function diagram(data, ui) {
    const side = (x, name, digit, session) => `<g transform="translate(${x} 0)">
        ${name.length <= 6 ? '<circle class="s fillc" cy="62" r="30"/>'
            : '<rect class="s fillc" x="-64" y="32" width="128" height="60" rx="30"/>'}
        <text class="person" y="67">${esc(name)}</text>
        <text class="mono" y="138" direction="ltr">482 716<tspan class="bad">${digit}</tspan></text>
        <text class="cap" y="162">${esc(data.session)} ${session}</text>
    </g>`;
    return `<figure>
        <svg viewBox="0 0 360 190" aria-hidden="true">
            <path class="rl" d="M102 62H148M212 62h46"/>
            <rect class="rs" x="148" y="30" width="64" height="64" rx="16"/>
            <path class="rl2" d="M168 50l24 24M192 50l-24 24"/>
            ${side(72, ui['sasv.you'], '3', 'A')}${side(288, ui['sasv.peer'], '8', 'B')}
        </svg>
        <figcaption>${esc(data.caption)}</figcaption>
    </figure>`;
}

module.exports = function encryptedChat({ data, locale, heading, lead, button, questions }) {
    return `<section class="hero vault"><div class="wrap">
        <div>
            <p class="eyebrow">${esc(data.eyebrow)}</p>
            <h1>${heading[0]} <span>${heading[1]}</span></h1>
            ${lead}
            <div class="actions">${button}
                <a class="secondary" href="/docs/cryptography/" hreflang="en">${esc(data.crypto)} <span aria-hidden="true">↗</span></a>
            </div>
            <ul class="facts">${data.facts.map(fact => `<li>${esc(fact)}</li>`).join('')}</ul>
        </div>
        ${example(data, locale.ui)}
    </div></section>
    <section id="how" class="wrap">
        <h2>${esc(data.stepsTitle)}</h2>
        <p class="sub">${esc(data.sub)}</p>
        <ol class="guide-body">
            ${data.steps.map(([name, text], i) => `<li class="card">${checks[i]}
                <span class="num" aria-hidden="true">0${i+1}</span>
                <h3>${esc(name)}</h3><p>${esc(text)}</p>
            </li>`).join('')}
        </ol>
    </section>
    <section class="wrap warning">
        <div class="split card">
            <div>
                <p class="eyebrow">${esc(data.warning)}</p>
                <h2>${esc(data.focus)}</h2>
                <p>${esc(data.paragraphs[0])}</p>
                <ol class="todo">${data.todo.map(text => `<li>${esc(text)}</li>`).join('')}</ol>
            </div>
            ${diagram(data, locale.ui)}
        </div>
    </section>${questions}`;
};
