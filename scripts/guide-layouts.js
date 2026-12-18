const encryptedChat = require('./encrypted-chat');
const { esc } = require('./guide-parts');

// Each layout arranges the same editorial elements in its own reading order.
const layouts = {
    'encrypted-chat': encryptedChat,
    'chat-without-registration': require('./registration-guide'),
    'p2p-chat': require('./p2p-guide'),
    'chat-without-phone-number': require('./phone-guide'),
    'encrypted-file-transfer': require('./file-guide'),
    'video-call-without-registration': require('./video-guide'),
    'securebit-vs-signal': require('./signal-guide'),
    'securebit-vs-telegram': require('./telegram-guide'),
    'securebit-vs-whatsapp': require('./whatsapp-guide')
};

function layout({ data, code, slug, home, open, faq, locale }) {
    const heading = data.heading.map(esc);
    const lead = `<p class="lead">${esc(data.lead)}</p>`;
    const button = `<a class="button" href="${home}">${esc(open)} <span aria-hidden="true">${locale.dir === 'rtl' ? '←' : '→'}</span></a>`;
    const questions = `<section class="wrap faq" id="faq">
        <h2>${esc(faq)}</h2><div>
        ${data.faq.map(([q, a, doc]) => {
            const link = doc === 'cryptography'
                ? ` <a href="/docs/cryptography/" hreflang="en">${esc(data.crypto)}</a>` : '';
            return `<details><summary>${esc(q)}</summary><p>${esc(a)}${link}</p></details>`;
        }).join('')}
        </div></section>`;
    return layouts[slug]({ data, code, locale, home, heading, lead, button, questions });
}
module.exports = { layout };
