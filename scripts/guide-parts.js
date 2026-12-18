const dialogues = require('./guide-dialogue.json');
const esc = text => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

const paths = {
    'encrypted-chat': 'M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3M12 14v3',
    unlocked: 'M4 10h14v11H4z M8 10V7a5 5 0 0 1 10 0M11 14v3',
    read: 'M1 12l5 5L17 6M10 16l2 2L23 7',
};
const icon = name => `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[name]}"/></svg>`;

function dialogue(code, ui) {
    const [title, ...messages] = dialogues[code] || dialogues.en;
    return `<figure class="thread"><figcaption>${esc(title)}</figcaption>
        ${messages.map((message, index) => {
            const sent = index % 2 === 0;
            return `<div class="bubble ${sent ? 'sent' : 'received'}">
                <p>${esc(message)}</p>
                <div><time dir="ltr">14:${index < 2 ? '26' : '27'}</time>${sent ? icon('read') : ''}
                    <span>${icon(sent ? 'encrypted-chat' : 'unlocked')}${esc(ui[sent ? 'chat.encrypted' : 'chat.decrypted'])}</span>
                </div>
            </div>`;
        }).join('')}</figure>`;
}

module.exports = { esc, dialogue };
