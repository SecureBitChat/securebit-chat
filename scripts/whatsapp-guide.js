const { esc } = require('./guide-parts');
const comparisonGuide = require('./comparison-guide');

function selector(data) {
    const services = ['SecureBit', 'WhatsApp'];
    return `<div class="demo card">
        <div class="demo-head" id="pdf-summary">${esc(data.pdf)}</div>
        <div class="tabs" role="radiogroup" aria-labelledby="pdf-summary">
            ${services.map((name,i) => `<label><input type="radio" name="messenger" value="${i}" aria-controls="copies-${i}" ${i === 0 ? 'checked' : ''}><span>${name}</span></label>`).join('')}
        </div>
        <div aria-live="polite" aria-atomic="true">
            ${services.map((name,i) => `<ul id="copies-${i}" aria-label="${name}">
                ${data.summary.map(row => `<li><span>${esc(row[0])}</span><b>${esc(row[i+1])}</b></li>`).join('')}
            </ul>`).join('')}
        </div>
    </div>`;
}

module.exports = function whatsappGuide(props) {
    const { data, locale, code } = props;
    const file = code === 'ru' ? 'Афиша.pdf' : 'Poster.pdf';
    const screens = [
        `<span class="mock on">${esc(locale.ui['intro.createCta'])}</span><span class="field">${esc(data.codes)}</span>`,
        `<span class="field"><bdi>${file}</bdi> · 8 ${esc(data.unit)}</span><span class="mock on">${esc(locale.ui['file.accept'])}</span>`,
        `<span class="field">${esc(data.folder)} / <bdi>${file}</bdi></span><span class="mock">${esc(data.remove)}</span>`
    ];
    return comparisonGuide(props, { service: 'WhatsApp', selector, screens });
};
