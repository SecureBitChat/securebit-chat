const { esc } = require('./guide-parts');
const comparisonGuide = require('./comparison-guide');

function selector(data) {
    const [you,partner,lawyer,server] = data.nodes.map(esc);
    return `<div class="demo card">
        <div class="demo-head" id="group-title">${esc(data.group)}</div>
        <div class="tabs" role="radiogroup" aria-labelledby="group-title">
            ${['SecureBit','Telegram'].map((name,i) => `<label><input type="radio" name="group-route" value="${i}" aria-controls="route-${i}" ${i === 0 ? 'checked' : ''}><span>${name}</span></label>`).join('')}
        </div>
        <div class="network" aria-hidden="true">
            <svg viewBox="0 0 400 230">
                <path class="direct" d="M200 45L75 180H325Z"/>
                <g class="cloud">
                    <path d="M200 45V135M75 180L200 135L325 180"/>
                    <rect x="156" y="112" width="88" height="46" rx="10"/>
                    <text x="200" y="140">${server}</text>
                </g>
                <circle cx="200" cy="45" r="32"/><text x="200" y="50">${you}</text>
                ${[partner,lawyer].map((name,i) => {
                    const x = i ? 325 : 75;
                    const radius = name.length > 7 ? 52 : name.length > 5 ? 40 : 32;
                    return `<rect x="${x-radius}" y="148" width="${2*radius}" height="64" rx="32"/><text x="${x}" y="185">${name}</text>`;
                }).join('')}
            </svg>
        </div>
        <div aria-live="polite" aria-atomic="true">
            ${data.routes.map(([title,body],i) => `<p class="route" id="route-${i}"><b>${esc(title)}</b> ${esc(body)}</p>`).join('')}
        </div>
    </div>`;
}

module.exports = function telegramGuide(props) {
    const { data, code } = props;
    const file = code === 'ru' ? 'Договор_итог.pdf' : 'Contract_final.pdf';
    const screens = [
        `<span class="mock">${esc(data.caption)}</span><span class="field">${esc(data.codes)}</span>`,
        `<span class="message sent">${esc(data.offer)}</span><span class="message">${esc(data.reply)}</span>`,
        `<span class="field"><bdi>${file}</bdi> ${props.locale.dir === 'rtl' ? '←' : '→'} ${esc(data.nodes[2])}</span><span class="mock on">${esc(data.send)}</span>`
    ];
    const summary = `<section class="wrap"><div class="card split">
        <div class="guide-body"><h2>${esc(data.focus)}</h2><p>${esc(data.paragraphs[0])}</p></div>
        <div><p>${esc(data.paragraphs[1])}</p>
            <a href="/docs/architecture/" hreflang="en">${esc(data.reference[1])} ↗</a>
        </div>
    </div></section>`;
    return comparisonGuide(props, { service: 'Telegram', selector, screens, summary });
};
