const { esc } = require('./guide-parts');

function network(data, dir) {
    const [home, other, relay, direct] = data.nodes.map(esc);
    return `<div class="demo card network">
        <div class="demo-head" id="route-title">${esc(data.routeTitle)}</div>
        <div class="tabs" role="radiogroup" aria-labelledby="route-title">
            ${data.tabs.map((tab,i) => `<label><input type="radio" name="route" value="${i}" aria-controls="route-${i}" ${i === 0 ? 'checked' : ''}><span>${esc(tab)}</span></label>`).join('')}
        </div>
        <div class="net" dir="ltr">
            <svg viewBox="0 0 400 210" aria-hidden="true">
                <g class="direct"><path d="M100 147H300"/><text direction="${dir}" x="200" y="172">${direct}</text></g>
                <g class="relay"><path d="M62 120C62 60 110 45 162 45M238 45c52 0 100 15 100 75"/></g>
                <g class="blocked"><path d="M100 147h72M228 147h72"/><path class="cross" d="M189 136l22 22M211 136l-22 22"/></g>
                <rect x="162" y="18" width="76" height="54" rx="12"/><text class="node" x="200" y="51">TURN</text>
                <rect x="24" y="120" width="76" height="54" rx="12"/><text class="node" x="62" y="153">A</text>
                <rect x="300" y="120" width="76" height="54" rx="12"/><text class="node" x="338" y="153">B</text>
                <g direction="${dir}"><text x="200" y="92">${relay}</text><text x="62" y="194">${home}</text><text x="338" y="194">${other}</text></g>
            </svg>
        </div>
        <div aria-live="polite" aria-atomic="true">
            ${data.routes.map(([title,body],i) => `<p class="say" id="route-${i}"><b>${esc(title)}</b> ${esc(body)}</p>`).join('')}
        </div>
    </div>`;
}

module.exports = function p2pGuide({ data, heading, button, lead, questions, code, locale }) {
    return `<section class="hero vault"><div class="wrap">
        <div>
            <p class="eyebrow">${esc(data.eyebrow)}</p>
            <h1>${heading[0]} <span>${heading[1]}</span></h1>
            ${lead}
            <div class="actions">${button}<a class="secondary" href="#stuck">${esc(data.cta)}</a></div>
            <ul class="facts">${data.facts.map(text => `<li>${esc(text)}</li>`).join('')}</ul>
        </div>
        ${network(data,locale.dir || 'ltr')}
    </div></section>
    <section id="stuck" class="wrap">
        <h2>${esc(data.stepsTitle)}</h2><p class="sub">${esc(data.subtitle)}</p>
        <ol class="guide-body">${data.steps.map(([title,body],i) => `
            <li class="card">
                <div class="bar" aria-hidden="true">${[0,1,2].map(j => `<i class="${j < i ? 'done' : j === i ? 'stop' : 'pending'}"></i>`).join('')}</div>
                <span class="num">0${i+1}</span><h3>${esc(title)}</h3><p>${esc(body)}</p>
            </li>`).join('')}
        </ol>
    </section>
    <section class="wrap compare">
        <h2 id="routes">${esc(data.focus)}</h2>
        <div class="card"><table aria-labelledby="routes">
            <thead><tr><td></td>${data.tabs.slice(0,2).map(tab => `<th scope="col">${esc(tab)}</th>`).join('')}</tr></thead>
            <tbody>${data.comparison.map(([row,direct,relay]) => `<tr><th scope="row">${esc(row)}</th><td>${esc(direct)}</td><td>${esc(relay)}</td></tr>`).join('')}</tbody>
        </table></div>
        <div class="after-table"><span>${esc(data.paragraphs[0])}</span>
            <a href="/docs/configuration/" hreflang="en">${esc(data.settings)}${code === 'en' ? '' : ' (EN)'} ↗</a>
        </div>
    </section>
    ${questions}`;
};
