const { esc } = require('./guide-parts');

function samples(data, unit, names) {
    const files = [[names[0], 'PDF', 12, true], [names[1], 'PDF', 60, false],
        [names[2], 'ZIP', 80, true], ['Setup.exe', 'EXE', 4, false]];
    return `<div class="demo card">
        <div class="demo-head" id="file-test">${esc(data.ask)}</div>
        <div role="radiogroup" aria-labelledby="file-test">
            ${files.map(([name,type,size],i) => `<label class="sample">
                <input type="radio" name="file-example" value="${i}" aria-controls="result-${i}" ${i === 0 ? 'checked' : ''}>
                <b dir="ltr">${esc(name)}</b><small dir="ltr">${type}, ${size} ${esc(unit)}</small>
            </label>`).join('')}
        </div>
        <div role="status" aria-atomic="true">
            ${files.map((file,i) => `<div id="result-${i}" class="verdict ${file[3] ? 'pass' : 'fail'}">
                <b>${esc(file[3] ? data.allowed : data.rejected)}</b> ${esc(data.reasons[i])}
            </div>`).join('')}
        </div>
    </div>`;
}

function sizeCards(data, ui) {
    const formats = ['.pdf', 'JPG, JPEG, PNG, GIF, WEBP, BMP, ICO', '.txt', '.zip'];
    return data.table.slice(1).map(([type,example,limit],i) => {
        const [amount, unit] = limit.split(/\s+(.+)/);
        if (![50,25,10,100].includes(Number(amount)) || !unit) throw new Error('Unexpected file limit: ' + limit);
        return `<div class="card size">
            <span>${esc(example)}</span>
            <b>${amount}<small>${esc(unit)}</small></b>
            <svg class="meter" width="100%" height="6" aria-hidden="true"><rect width="${amount}%" height="6" rx="3"/></svg>
            <h3>${esc(i === 1 ? ui['fileType.images'] : type)}</h3><p dir="ltr">${formats[i]}</p>
        </div>`;
    }).join('');
}

module.exports = function fileGuide({ data, locale, code, heading, lead, button, questions }) {
    const ui = locale.ui;
    const unit = data.table[1][2].replace(/^\d+\s+/, '');
    const names = code === 'ru'
        ? ['Договор.pdf', 'Скан_отчёта.pdf', 'Проект.zip', 'Договор_старый.pdf', 'Договор_подписан.pdf']
        : ['Contract.pdf', 'Scan_report.pdf', 'Project.zip', 'Contract_old.pdf', 'Contract_signed.pdf'];
    const mock = (key,on=false) => `<span class="mock${on ? ' on' : ''}">${esc(ui[key])}</span>`;
    const file = (name,size) => `<div class="file"><bdi>${esc(name)}</bdi><small>${esc(size)}</small></div>`;
    const screens = [
        mock('intro.createCta',true) + mock('intro.joinTitle'),
        file(names[3], '12 ' + unit) + `<div class="pair">${mock('file.reject')}${mock('file.accept',true)}</div>`,
        file(names[4],'72%') + '<div class="progress"></div>'
    ];
    return `<section class="hero vault"><div class="wrap">
        <div>
            <p class="eyebrow">${esc(data.eyebrow)}</p>
            <h1>${heading[0]} <span>${heading[1]}</span></h1>
            ${lead}
            <div class="actions">${button}<a class="secondary" href="#limits">${esc(data.limits)}</a></div>
            <ul class="facts">${data.facts.map(text => `<li>${esc(text)}</li>`).join('')}</ul>
        </div>
        ${samples(data,unit,names)}
    </div></section>
    <section class="wrap" id="limits">
        <h2>${esc(data.limits)}</h2><p class="sub">${esc(data.limitNote)}</p>
        <div class="sizes">${sizeCards(data,ui)}</div>
    </section>
    <section class="wrap" id="how">
        <h2>${esc(data.stepsTitle)}</h2><p class="sub">${esc(data.subtitle)}</p>
        <ol class="guide-body">${data.steps.map(([title,body],i) => `
            <li class="card">
                <div class="preview" aria-hidden="true">${screens[i]}</div>
                <span class="num">0${i+1}</span><h3>${esc(title)}</h3><p>${esc(body)}</p>
            </li>`).join('')}
        </ol>
    </section>
    <section class="wrap"><div class="split card">
        <div><p class="eyebrow">${esc(data.warning)}</p>
            <h2>${esc(data.focus)}</h2><p>${esc(data.paragraphs[0])}</p>
            <a href="/docs/faq/" hreflang="en">${esc(data.reference[1])} ↗</a>
        </div>
        <ol class="todo">${data.todo.map(text => `<li>${esc(text)}</li>`).join('')}</ol>
    </div></section>
    ${questions}`;
};
