const signalSources = [
    ['Signal · Privacy Policy', 'https://signal.org/legal/'],
    ['Signal Support · Linked Devices', 'https://support.signal.org/hc/en-us/articles/360007320551-Linked-Devices'],
    ['Signal Support · Phone numberless registration', 'https://support.signal.org/hc/en-us/articles/11197884108826-Phone-Numberless-Registration-for-Android-beta']
];
const signal = {
    ru: {
        label: 'SecureBit и Signal',
        title: 'SecureBit или Signal для защищённого чата без регистрации',
        description: 'Как пригласить человека в защищённый чат без установки приложения. Когда выбрать SecureBit для встречи, а когда удобнее доставка сообщений в Signal.',
        heading: ['SecureBit или Signal?', 'Когда у гостя нет аккаунта'],
        lead: '«А можно просто открыть в браузере?» В SecureBit можно. Отправьте приглашение, получите ответ и сверьте код. Гостю не придётся устанавливать приложение, регистрироваться или давать вам номер телефона.',
        stepsTitle: 'Как вы будете общаться?',
        choices: ['Разовый разговор', 'Встреча с командой', 'В разное время'],
        steps: [
            ['SecureBit для одной консультации', 'Вы с переводчиком уже на связи. Нужно показать страницу договора, уточнить одну фразу и забрать правку. Откройте личный чат и передайте файл. Его содержимое доступно только вам и переводчику. Сообщения и файлы не остаются на серверах SecureBit.'],
            ['SecureBit для встречи с приглашённым специалистом', 'Подключите переводчика к отдельной защищённой группе с коллегами. В веб-версии можно собрать до восьми человек, сверить общий код и начать голосовой звонок или видеоконференцию. Вы сами решаете, какие материалы показать гостю.'],
            ['Signal для переписки с паузами', 'Вы закончили работу, а переводчик откроет документ утром. В Signal можно отправить сообщение сейчас и уйти из сети. В SecureBit для передачи файла вам придётся выбрать время, когда вы оба онлайн.']
        ],
        focus: 'Что происходит после нажатия «Отправить»?',
        eyebrow: "Сравнение мессенджеров",
        cta: "Сравнить возможности",
        comparisonTitle: "SecureBit и Signal в сравнении",
        sub: "Оба мессенджера используют сквозное шифрование. Разница заметна, когда собеседник выходит из сети.",
        send: ["Вы нажимаете «Отправить»","Сообщение шифруется на вашем устройстве."],
        delivery: [[["Собеседник на связи","Сообщение передаётся во время активного сеанса."],["Сеанс завершён","На серверах SecureBit не остаётся копии для последующей доставки."]],[["Телефон собеседника выключен","Сообщение ждёт в очереди в зашифрованном виде. Signal не может его прочитать."],["Собеседник снова в сети","Устройство получает сообщение. История остаётся на устройствах участников."]]],
        comparison: [["Гостю нужно приложение","Нет, достаточно браузера","Да"],["Регистрация","Не требуется","По номеру телефона. В бета-версии для Android можно без номера за разовую плату"],["Доставка офлайн","Нет, оба участника должны быть на связи","Да"],["История переписки","На сервере не хранится","На устройствах участников"],["На рабочем компьютере","Откройте сайт в совместимом браузере","Привяжите Signal Desktop к основному устройству"],["Сквозное шифрование","Да","Да"]],
        checked: "Сведения о Signal проверены в декабре 2026 года.",
        reference: ['architecture', 'Как устроена передача сообщений в SecureBit (EN)'],
        sources: signalSources,
        faqTitle: 'Перед встречей',
        faq: [
            ['У нас обоих уже есть Signal. Зачем открывать SecureBit?', 'Для постоянного диалога можно остаться в Signal. SecureBit пригодится, если вы хотите провести отдельную встречу в браузере, пригласить человека без аккаунта или обойтись без серверной очереди сообщений. Для разовой беседы сверьте с гостем семь цифр сеанса SB3 по надёжному каналу.'],
            ['Как подключиться с рабочего компьютера?', 'Если правила организации разрешают, откройте SecureBit в совместимом браузере. Привязывать компьютер к телефону не нужно. Для использования Signal Desktop компьютер связывают с основным устройством Signal.'],
            ['Что нужно сохранить до выхода?', 'Скачайте нужную версию документа и запишите согласованные правки. В следующем сеансе сервер не восстановит переписку. У собеседника останутся файлы, которые он сохранил у себя.']
        ]
    },
    en: {
        label: 'SecureBit vs Signal',
        title: 'SecureBit vs Signal for Private Chats With Guests',
        description: 'Invite a guest to a private browser chat without an account. Compare a live SecureBit session with Signal’s encrypted delivery when someone is offline.',
        heading: ['SecureBit or Signal?', 'When your guest has no account'],
        lead: '“Can I just open it in my browser?” With SecureBit, yes. Send an invitation, enter the response and compare safety codes. Your guest can join without installing an app, signing up or giving you a phone number.',
        stepsTitle: 'How will you work together?',
        choices: ['One conversation', 'Team meeting', 'Different schedules'],
        steps: [
            ['SecureBit for a single consultation', 'You and a translator are both online. You need to share one page of a contract, check a phrase and get the revision back. Send the file in a private chat. Only you and the translator can read its contents. SecureBit keeps no messages or files on its servers.'],
            ['SecureBit for a meeting with a guest', 'Invite the translator and your colleagues to a separate encrypted group. Up to eight people can check a shared safety code and start a voice call or video conference in the web app. You choose which materials to share with your guest.'],
            ['Signal for a conversation with pauses', 'You are signing off and the translator will open the document tomorrow. Signal lets you send a message now and go offline. To transfer the file in SecureBit, you would need to find a time when both of you are connected.']
        ],
        focus: 'What happens after you press Send?',
        eyebrow: "Messenger comparison",
        cta: "Compare side by side",
        comparisonTitle: "Side by side",
        sub: "Both use end-to-end encryption. The difference shows up when the other person goes offline.",
        send: ["You press Send","The message is encrypted on your device."],
        delivery: [[["They must be online","Delivery happens during a live session."],["The session ends","SecureBit keeps no server copy for later delivery."]],[["Their phone is off","The encrypted message waits in a queue that Signal cannot read."],["They reconnect","The message arrives and history stays on their devices."]]],
        comparison: [["Guest needs an app","No, a browser is enough","Yes"],["Sign-up","None","Phone number, or a one-time purchase without a number in the Android beta"],["Offline delivery","No, both must be online","Yes"],["Chat history","No server archive","Stored on your devices"],["On a work computer","Open in a compatible browser","Link Signal Desktop to your primary device"],["End-to-end encryption","Yes","Yes"]],
        checked: "Signal details checked in December 2026.",
        reference: ['architecture', 'How SecureBit delivers messages'],
        sources: signalSources,
        faqTitle: 'Before you meet',
        faq: [
            ['We both use Signal already. Why open SecureBit?', 'For an ongoing conversation, staying in Signal may be easier. SecureBit is useful for a separate browser session, a guest without an account or an exchange without a server delivery queue. For a one-off chat, compare the seven digits of the SB3 session with your guest over a trusted channel.'],
            ['Can I join on my work computer?', 'If your workplace allows it, open SecureBit in a compatible browser. You do not need to link the computer to your phone. Signal Desktop requires linking the computer to your primary Signal device.'],
            ['What should I save before leaving?', 'Download the version you need and record any agreed edits. The next SecureBit session cannot restore the conversation from a server. Your contact keeps any files they saved locally.']
        ]
    }
};
const telegram = [
    ['Telegram FAQ · Cloud Chats', 'https://telegram.org/faq#q-so-how-do-you-encrypt-data'],
    ['Telegram FAQ · Secret Chats', 'https://telegram.org/faq#q-how-are-secret-chats-different'],
    ['Telegram FAQ · Group calls', 'https://telegram.org/faq#calls-voice-chats-and-live-streams']
];
const whatsapp = [
    ['WhatsApp · Privacy', 'https://www.whatsapp.com/privacyquestions'],
    ['WhatsApp · Privacy Policy (EEA)', 'https://www.whatsapp.com/legal/privacy-policy-eea'],
    ['WhatsApp · Usernames', 'https://faq.whatsapp.com/658755553162769/']
];
module.exports = {
    ru: {
        'securebit-vs-signal': signal.ru,
        'securebit-vs-telegram': {
            label: 'SecureBit и Telegram',
            title: 'SecureBit или Telegram для закрытой группы',
            description: 'Как обсудить конфиденциальный вопрос втроём или с командой до восьми человек со сквозным шифрованием и без серверной истории сообщений.',
            heading: ['SecureBit или Telegram?', 'Когда секретный чат нужен на троих'],
            lead: 'В Telegram секретный чат со сквозным шифрованием рассчитан на двоих. В SecureBit вы можете собрать до восьми человек в одном чате со сквозным шифрованием. Мы не храним сообщения на серверах.',
            stepsTitle: 'Как обсудить цену сделки и сохранить только итог',
            steps: [
                ['Соберите тех, кто принимает решение', 'Вы с партнёром хотите показать юристу условия сделки. Для этого не придётся пересылать ему старую переписку. Создайте группу SecureBit на троих и сверьте общий код безопасности.'],
                ['Обсудите предложения в закрытой группе', 'Напишите, какую сумму готовы предложить. Если начнётся торг, перейдите в голосовой звонок или видеоконференцию. Участники увидят аргументы друг друга, а на сервере не появится архив с вашими ценами.'],
                ['Передайте только согласованную версию', 'После встречи отправьте готовый договор юристу в личном чате. Файл шифруется на вашем устройстве. Его содержимое доступно вам и получателю. Остальным участникам группы файл не отправляется.']
            ],
            focus: 'Когда удобнее оставить группу в Telegram',
            eyebrow: "Сравнение мессенджеров",
            cta: "Сравнить возможности",
            comparisonTitle: "SecureBit и Telegram в сравнении",
            checked: "Сведения о Telegram проверены в декабре 2026 года.",
            group: "Группа из трёх человек",
            nodes: ["Вы","Партнёр","Юрист","Сервер"],
            routes: [["Сообщение могут прочитать только трое участников.","На серверах SecureBit история переписки не сохраняется."],["У каждого участника зашифровано соединение с сервером.","В обычной группе Telegram нет сквозного шифрования сообщений. История хранится в облаке Telegram."]],
            visit: "Вы, партнёр и юрист договариваетесь об условиях сделки.",
            codes: "Сверьте код на всех трёх экранах",
            offer: "Предлагаем 48 000.",
            reply: "Давайте обсудим встречное предложение по звонку.",
            send: "Отправить в личный чат",
            paragraphs: ["Облачная история удобна, если завтра понадобится восстановить ход переговоров и найти предложения сторон.","В SecureBit можно обсудить условия без серверного архива. Сохраните итоговый договор до выхода из чата. Восстановить переписку с сервера позже не получится."],
            comparison: [["Сквозное шифрование сообщений в группе","Да","Нет, в обычной группе шифруется связь с сервером"],["Чаты со сквозным шифрованием","Личные и групповые","Секретные чаты на двоих"],["Размер группы со сквозным шифрованием переписки","До 8 человек в веб-версии","Таких групп нет"],["История на сервере","Не хранится","Хранится в облаке"],["Групповые звонки со сквозным шифрованием","Да, в веб-версии","Да, до 200 человек"],["Вход в чат","В браузере без регистрации","Аккаунт с привязкой к номеру телефона"]],
            caption: "Общий код безопасности",
            reference: ['architecture','Как устроен SecureBit (EN)'], sources: telegram,
            faqTitle: 'Кто ещё может прочитать разговор?',
            faq: [
                ['Увидит ли оператор сервера текст сообщений?', 'Нет. Если для связи нужен ретранслятор TURN, через него проходят зашифрованные пакеты. Оператор может видеть сетевые адреса и время передачи. Ключи для чтения сообщений остаются у участников. В группе SecureBit каждая пара участников использует SB3. Подписанное подтверждение означает, что устройство получило сообщение, хотя человек мог его ещё не прочитать.'],
                ['Можно ли провести встречу без установки приложения?', 'Да. Участники могут открыть веб-версию SecureBit в совместимом браузере и присоединиться без регистрации. Для звонков на Linux используйте браузер.'],
                ['Останется ли копия у участника?', 'Участник может сохранить файл, скопировать сообщение или сделать снимок экрана. Поэтому перед обсуждением проверьте, кто вошёл в группу.']
            ]
        },
        'securebit-vs-whatsapp': {
            label: 'SecureBit и WhatsApp',
            title: 'SecureBit или WhatsApp для разовой передачи документов',
            description: 'Как передать документ без обмена номерами и без хранения файла на сервере. Сравниваем личный чат SecureBit и доставку сообщений в WhatsApp.',
            heading: ['SecureBit или WhatsApp?', 'Передайте документ, не оставляя свой номер'],
            lead: 'Если вам нужно один раз отправить файл человеку, с которым вы больше не планируете общаться, откройте SecureBit. Не нужно регистрироваться, давать номер телефона или загружать документ на сервер для последующей доставки.',
            stepsTitle: 'Один документ, один получатель',
            steps: [
                ['Покажите приглашение вместо номера', 'Представьте, что вы в копицентре. Сотрудник просит прислать PDF в WhatsApp. Предложите ему открыть SecureBit на компьютере. Обменяйтесь приглашением и ответом, затем сверьте код безопасности на двух экранах.'],
                ['Передайте файл, пока вы оба на связи', 'Сотрудник видит имя и размер PDF и подтверждает приём. Файл шифруется на вашем устройстве. Содержимое доступно только вам и получателю. У SecureBit не остаётся серверной копии, которую можно скачать позже.'],
                ['Перед уходом проверьте скачанную копию', 'После печати попросите сотрудника удалить PDF с компьютера. Закрытие чата не стирает уже скачанный файл. Это особенно важно на общем устройстве.']
            ],
            focus: 'Чем это отличается от WhatsApp?',
            eyebrow: "Сравнение мессенджеров",
            cta: "Сравнить возможности",
            comparisonTitle: "SecureBit и WhatsApp в сравнении",
            checked: "Сведения о WhatsApp проверены в декабре 2026 года.",
            pdf: "После отправки одного PDF",
            summary: [["Ваш номер телефона","Не запрашивается","Можно скрыть от нового контакта с помощью имени пользователя"],["Копия на сервере для доставки","Нет","В зашифрованном виде до 30 дней (ЕЭЗ)"],["Скачанная копия","Остаётся до удаления","Остаётся до удаления"]],
            visit: "Как передать документ на печать в копицентре.",
            codes: "Сверьте коды на двух экранах",
            folder: "Загрузки",
            remove: "Попросите удалить файл",
            unit: "МБ",
            sub: "Оба сервиса используют сквозное шифрование личных сообщений. Разница видна, когда получатель не в сети.",
            delivery: [[["Вы выбираете момент","Вы и получатель одновременно на связи."],["Файл передаётся","На сервере нет очереди для последующей доставки."],["Связь оборвалась","Подключитесь заново и повторите передачу."]],[["Вы отправляете, когда удобно","Получатель может быть не в сети."],["Файл ждёт доставки","По правилам для ЕЭЗ зашифрованные медиафайлы могут храниться на сервере до 30 дней."],["Получатель снова в сети","Файл может прийти без повторной отправки."]]],
            comparison: [["Аккаунт","Нет","Для регистрации нужен номер телефона"],["Номер при первом контакте","Не запрашивается","Можно скрыть от нового контакта с помощью имени пользователя"],["Копия на сервере для доставки","Нет","В зашифрованном виде до 30 дней (ЕЭЗ)"],["Получатель не в сети","Подключиться заново и повторить передачу","Возможна доставка позже"],["Личные сообщения","Сквозное шифрование","Сквозное шифрование"]],
            reference: ['faq','Как SecureBit передаёт файлы (EN)'], sources: whatsapp,
            faqTitle: 'Перед первым обменом',
            faq: [
                ['Можно ли не показывать номер, если мы в разных городах?', 'Да. Отправьте приглашение через личный канал, в котором ваш номер скрыт. Проверьте подпись в письме и данные профиля. Сам SecureBit номер не запрашивает.'],
                ['Что делать, если документ нужно обсудить с коллегами?', 'В SecureBit можно создать защищённую группу и провести голосовой звонок или видеоконференцию. Если сам документ нужен одному человеку, отправьте его отдельно в личном чате. Участники подключаются через SB3. SFrame защищает групповой звонок, а документ остаётся в личном чате, куда вы его отправили.'],
                ['Обязательно каждый раз открывать сайт?', 'Нет. У SecureBit есть приложения для Windows, Linux и macOS, а также нативные клиенты Android и iOS. Для разового обмена достаточно браузера.']
            ]
        }
    },
    en: {
        'securebit-vs-signal': signal.en,
        'securebit-vs-telegram': {
            label: 'SecureBit vs Telegram',
            title: 'SecureBit vs Telegram for Private Group Chats',
            description: 'Discuss a confidential decision with three to eight people using end-to-end encrypted group messages without a server archive. Compare SecureBit with Telegram.',
            heading: ['SecureBit or Telegram?', 'When a private chat needs a third person'],
            lead: 'Telegram limits end-to-end encrypted Secret Chats to two people. SecureBit lets up to eight people chat with end-to-end encryption in the web app. We keep no message history on our servers.',
            stepsTitle: 'Discuss the price and keep only the agreement',
            steps: [
                ['Bring in the decision makers', 'You and a business partner want a lawyer to review a deal. You can bring the lawyer into a new SecureBit group without forwarding your earlier conversation. All three of you check the same safety code.'],
                ['Keep the negotiation within the group', 'Share the figure you would be willing to offer. Switch to a voice call or video conference to talk through a counteroffer. The people in the room can see the figures without leaving a pricing history on a server.'],
                ['Send just the final draft', 'After the meeting, send the contract to your lawyer in a private chat. Your device encrypts the file. Only you and the recipient can read its contents. The other group members do not receive it.']
            ],
            focus: 'When to keep the group in Telegram',
            eyebrow: "Messenger comparison",
            cta: "Compare side by side",
            comparisonTitle: "Side by side",
            checked: "Telegram details checked in December 2026.",
            group: "A group of three",
            nodes: ["You","Partner","Lawyer","Server"],
            routes: [["Only the three of you can read it.","SecureBit keeps no message history on its servers."],["Encryption between each device and Telegram.","Ordinary group chats are stored in the Telegram cloud without end-to-end encryption."]],
            visit: "A negotiation with a partner and a lawyer, in three moves.",
            codes: "Same code on all three screens",
            offer: "Our offer is 48,000.",
            reply: "Let’s discuss the counteroffer on a call.",
            send: "Send privately",
            paragraphs: ["Cloud history helps when someone needs to retrace the negotiation later.","Choose SecureBit for a live discussion without a server archive. Save the agreed terms before leaving."],
            comparison: [["End-to-end encryption for group messages","Yes","No, ordinary groups use client-server encryption"],["End-to-end encrypted text chats","Private chats and groups","Secret Chats for two people"],["Group size for end-to-end encrypted text","Up to 8 in the web app","Not available"],["Server history","None","Cloud history"],["End-to-end encrypted group calls","Yes, in the web app","Yes, up to 200 people"],["Joining","Browser, no registration","Account tied to a phone number"]],
            caption: "Group safety code",
            reference: ['architecture','SecureBit architecture'], sources: telegram,
            faqTitle: 'Who else can read the discussion?',
            faq: [
                ['Can a relay operator read messages?', 'No. A TURN relay forwards encrypted packets when a direct connection is unavailable. Its operator can see network addresses and timing. The participants hold the keys needed to read messages. Each pair in a SecureBit group uses SB3. A signed receipt confirms that a device accepted the message, even if nobody has read it yet.'],
                ['Can guests join without installing anything?', 'Yes. Open SecureBit in a compatible browser and join without registering. Use the browser for calls on Linux.'],
                ['Can someone keep a copy?', 'A participant can save a file, copy text or take a screenshot. Check who is present before sharing sensitive details.']
            ]
        },
        'securebit-vs-whatsapp': {
            label: 'SecureBit vs WhatsApp',
            title: 'SecureBit vs WhatsApp for One-Time Document Transfers',
            description: 'Send a document without exchanging numbers or leaving a file on a server for later delivery. Compare a live SecureBit session with WhatsApp.',
            heading: ['SecureBit or WhatsApp?', 'Send a document without sharing your number'],
            lead: 'If you only need to send someone a file once, open SecureBit. You can skip registration, keep your phone number private and transfer the document without uploading it to a server for later delivery.',
            stepsTitle: 'One document, one recipient',
            steps: [
                ['Show an invitation instead of a phone number', 'A print shop asks you to send a PDF via WhatsApp. Ask the clerk to open SecureBit on the shop computer. Exchange the invitation and response, then compare the safety codes on both screens.'],
                ['Send while you are both online', 'The clerk sees the name and size of the PDF and accepts it. Your device encrypts the file. Only you and the recipient can read its contents. SecureBit keeps no server copy for later pickup.'],
                ['Check the local copy before leaving', 'After printing, ask the clerk to remove the PDF from the computer. Closing the chat cannot erase an existing download. This matters especially on a shared device.']
            ],
            focus: 'How does WhatsApp differ?',
            eyebrow: "Messenger comparison",
            cta: "Compare side by side",
            comparisonTitle: "Side by side",
            checked: "WhatsApp details checked in December 2026.",
            pdf: "After you send one PDF",
            summary: [["Your phone number","Not requested","A username can hide it from new contacts"],["Server copy for delivery","None","Encrypted, up to 30 days (EEA)"],["Downloaded copy","Stays until deleted","Stays until deleted"]],
            visit: "A visit to a print shop, start to finish.",
            codes: "Compare both safety codes",
            folder: "Downloads",
            remove: "Ask them to delete it",
            unit: "MB",
            sub: "Both encrypt personal messages end to end. The difference is how a file travels.",
            delivery: [[["You choose the moment","Both of you are connected."],["The file goes across","There is no delivery queue."],["If they disconnect","Reconnect and send it again."]],[["Send when you’re ready","The recipient can be offline."],["The file can wait","The EEA policy allows encrypted media to be stored for delivery for up to 30 days."],["They reconnect","The file can arrive without you resending it."]]],
            comparison: [["Account","None","Phone number required"],["Your number and a new contact","Not requested","A username can hide it from new contacts"],["Server copy for delivery","None","Encrypted, up to 30 days (EEA)"],["Recipient is offline","Reconnect and send again","Delivered later"],["Personal messages","End-to-end encrypted","End-to-end encrypted"]],
            reference: ['faq','SecureBit file transfers'], sources: whatsapp,
            faqTitle: 'Before your first exchange',
            faq: [
                ['Can I keep my number private from someone in another city?', 'Yes. Send the invitation through a private channel that hides your phone number. Check your email signature and profile details. SecureBit itself does not ask for a number.'],
                ['What if several colleagues need to discuss the document?', 'Start a secure group in SecureBit and talk over a voice call or video conference. If only one person needs the document, send it separately in a private chat. Each participant connects over SB3. SFrame protects the group call, while the document stays in the private chat where you sent it.'],
                ['Do I have to open the website every time?', 'No. SecureBit has desktop apps for Windows, Linux and macOS and native clients for Android and iOS. A browser is enough for a one-time exchange.']
            ]
        }
    }
};
