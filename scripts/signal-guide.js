const comparisonGuide = require('./comparison-guide');
const { esc } = require('./guide-parts');

function selector(data) {
    return `<div class="demo card">
        <div class="demo-head" id="situation">${esc(data.stepsTitle)}</div>
        <div class="tabs" role="radiogroup" aria-labelledby="situation">
            ${data.choices.map((choice,i) => `<label><input type="radio" name="situation" value="${i}" aria-controls="case-${i}" ${i === 0 ? 'checked' : ''}><span>${esc(choice)}</span></label>`).join('')}
        </div>
        <div class="advice" aria-live="polite" aria-atomic="true">
            ${data.steps.map(([title,text],i) => `<section id="case-${i}"><h3>${esc(title)}</h3><p>${esc(text)}</p></section>`).join('')}
        </div>
    </div>`;
}

module.exports = function signalGuide(props) {
    const { data } = props;
    const delivery = data.delivery.map(steps => [data.send, ...steps]);
    return comparisonGuide({ ...props, data: { ...data, delivery } }, { service: 'Signal', selector });
};
