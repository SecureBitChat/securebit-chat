const { esc } = require('./guide-parts');

function walkthrough(data, screens) {
    return `
    <section class="wrap example-steps">
        <h2>${esc(data.stepsTitle)}</h2><p class="sub">${esc(data.visit)}</p>
        <ol>${data.steps.map(([title,body],i) => `
            <li class="card">
                <div><span class="num">0${i+1}</span><h3>${esc(title)}</h3><p>${esc(body)}</p></div>
                <div class="preview" aria-hidden="true">${screens[i]}</div>
            </li>`).join('')}
        </ol>
    </section>`;
}

function delivery(data, service) {
    return `<section class="wrap delivery">
        <h2>${esc(data.focus)}</h2>
        <p class="sub">${esc(data.sub)}</p>
        <div class="guide-body">
            ${['SecureBit',service].map((name,i) => `<div class="card lane"><h3>${name}</h3><ol>
                ${data.delivery[i].map(([title,body]) => `<li><b>${esc(title)}</b>${esc(body)}</li>`).join('')}
            </ol></div>`).join('')}
        </div>
        <a href="/docs/${esc(data.reference[0])}/" hreflang="en">${esc(data.reference[1])} ↗</a>
    </section>`;
}

module.exports = function comparisonGuide({ data, locale, heading, lead, button, questions }, { service, selector, screens, summary }) {
    return `<section class="hero vault guest"><div class="wrap">
        <div>
            <p class="eyebrow">${esc(data.eyebrow)}</p>
            <h1>${heading[0]} <span>${heading[1]}</span></h1>
            ${lead}
            <div class="actions">${button}<a class="secondary" href="#compare">${esc(data.cta)}</a></div>
        </div>
        ${selector(data)}
    </div></section>${screens ? walkthrough(data, screens) : ''}
    ${summary || delivery(data, service)}
    <section id="compare" class="wrap compare">
        <h2 id="compare-heading">${esc(data.comparisonTitle)}</h2>
        <div class="card"><table aria-labelledby="compare-heading">
            <thead><tr><td></td><th scope="col">SecureBit</th><th scope="col">${service}</th></tr></thead>
            <tbody>${data.comparison.map(([row,sb,other]) => `<tr><th scope="row">${esc(row)}</th><td>${esc(sb)}</td><td>${esc(other)}</td></tr>`).join('')}</tbody>
        </table></div>
        <p class="checked">${esc(data.checked)}</p>
    </section>
    ${questions}
    <div class="sources"><span>${esc(locale.ui['guides.sources'])}</span>
        ${data.sources.map(([label,url]) => `<a href="${esc(url)}" hreflang="en" rel="noopener">${esc(label)} ↗</a>`).join('')}
    </div>`;
};
