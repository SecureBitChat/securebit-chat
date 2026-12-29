// Only publish translations that have their own complete copy.
const comparisons = require('./compare-content');
module.exports = {
    "ru": {
        "encrypted-file-transfer": {
            "label": "Передача файлов",
            "title": "Передать файл без регистрации и ссылки на скачивание",
            "description": "Как передать PDF, фото или ZIP другому человеку в браузере. Сверка кода, согласие получателя и ограничения размера для разных форматов.",
            "heading": [
                "Передача файлов",
                "без облачного хранилища"
            ],
            "lead": "«Пришлите финальную версию, только не выкладывайте её на диск». Если получатель сейчас на связи, передайте PDF из своего браузера в его браузер. Ссылки, которую потом придётся закрывать, не останется.",
            "table": [
                [
                    "Формат",
                    "Пример",
                    "Лимит"
                ],
                [
                    "PDF",
                    "Договор",
                    "50 МБ"
                ],
                [
                    "JPG, PNG",
                    "Снимок",
                    "25 МБ"
                ],
                [
                    "TXT",
                    "Заметки",
                    "10 МБ"
                ],
                [
                    "ZIP",
                    "Архив",
                    "100 МБ"
                ]
            ],
            "stepsTitle": "Что увидит получатель",
            "steps": [
                [
                    "Подключитесь к чату",
                    "Создайте приглашение и отправьте его лично. Получатель выбирает «Присоединиться к каналу», вставляет приглашение и присылает ответ. Вставьте его в исходной вкладке."
                ],
                [
                    "Сначала имя и размер",
                    "Сверьте код безопасности по отдельному звонку. Договоритесь, как называется нужный файл и сколько он весит. Если вместо подписанного договора пришёл запрос на «Договор_старый.pdf», отклоните его."
                ],
                [
                    "После согласия начнётся передача",
                    "Выберите подписанный договор и дождитесь подтверждения. Оставьте обе вкладки открытыми до конца передачи. Попросите получателя открыть PDF и проверить страницу с подписями."
                ]
            ],
            "focus": "Почему PDF на 60 МБ не проходит?",
            "paragraphs": [
                "Лимит для PDF составляет 50 МБ. Если это обычный скан, уменьшите разрешение при экспорте или разделите документ на части."
            ],
            "reference": [
                "faq",
                "Подробнее о передаче файлов (EN)"
            ],
            "faq": [
                [
                    "Можно забрать файл завтра?",
                    "Только если отправитель снова будет на связи и передаст файл. У SecureBit нет почтового ящика для отложенной доставки."
                ],
                [
                    "Что делать, если связь оборвалась?",
                    "Уточните, сохранился ли полный документ. Если нет, восстановите соединение, проверьте код и повторите отправку. Новый сеанс SB3 использует новые ключи. Фрагменты файла дополнительно шифруются с помощью AES-256-GCM."
                ],
                [
                    "Удалится ли сохранённый файл при закрытии чата?",
                    "Нет. Получатель управляет скачанной копией. Проверьте, нет ли в документе лишних страниц, комментариев или метаданных."
                ]
            ],
            "faqTitle": "После нажатия «Отправить»",
            "eyebrow": "Зашифрованная передача файлов",
            "facts": [
                "Без аккаунта",
                "Без копии в облаке",
                "Получатель подтверждает приём"
            ],
            "ask": "Можно ли отправить этот файл?",
            "limits": "Ограничения по размеру",
            "limitNote": "У каждого формата свой лимит.",
            "allowed": "Можно отправить.",
            "rejected": "Файл отклонён.",
            "reasons": [
                "Для PDF разрешено до 50 МБ. Договор занимает 12 МБ.",
                "PDF больше 50 МБ. Уменьшите разрешение скана или разделите документ на части.",
                "Архив занимает 80 МБ при лимите 100 МБ для ZIP.",
                "Программы и скрипты блокируются независимо от размера."
            ],
            "subtitle": "До подтверждения видны имя и размер файла. Передача содержимого начнётся после согласия.",
            "warning": "Файл отклонён",
            "todo": [
                "Убедитесь, что подписи и мелкий текст остались разборчивыми.",
                "Не пересохраняйте оригинал с электронной подписью.",
                "Договоритесь, как передать оригинал без изменений."
            ]
        },
        "video-call-without-registration": {
            "label": "Видеозвонок в браузере",
            "title": "Видеозвонок без регистрации и установки приложения",
            "description": "Как созвониться вдвоём в браузере через SecureBit, проверить собеседника, разрешить камеру и микрофон и устранить проблемы со звуком.",
            "heading": [
                "Видеозвонок",
                "без регистрации"
            ],
            "lead": "Бабушка открыла SecureBit на планшете и спрашивает, когда же вас увидит. Сначала нужно соединить устройства, а потом принять вызов. Первую часть удобнее пройти вместе по телефону.",
            "stepsTitle": "Что сказать человеку на другом конце",
            "steps": [
                [
                    "«Я пришлю приглашение, а ты отправь мне ответ»",
                    "Создайте приглашение. Попросите собеседницу выбрать «Присоединиться к каналу» и вставить ваш код. Ей нужно вернуть появившийся ответ. Введите его в первой вкладке."
                ],
                [
                    "«Прочитай мне код с экрана по одной цифре»",
                    "Если вы уже разговариваете по знакомому номеру, сверьте весь код безопасности вслух. Подтвердите совпадение на обоих устройствах. Теперь можно закончить обычный звонок, чтобы освободить микрофон."
                ],
                [
                    "«Сейчас я позвоню в чате»",
                    "Выберите видеозвонок. Разрешите сайту использовать камеру и микрофон. Предупредите собеседницу, что запрос браузера на доступ и кнопка «Принять» в самом чате выполняют разные задачи."
                ]
            ],
            "focus": "Вас видно, но не слышно",
            "paragraphs": [
                "Проверьте, включён ли микрофон в звонке и разрешён ли он для сайта. Если подключены наушники, убедитесь, что выбран их микрофон."
            ],
            "reference": [
                "calls",
                "Как устроены звонки (EN)"
            ],
            "faq": [
                [
                    "Достаточно отправить одну ссылку?",
                    "Приглашение начинает обмен. Чтобы установить соединение, создателю ещё нужен ответ второго участника."
                ],
                [
                    "Могу я сначала написать сообщение?",
                    "Да. После проверки кода можно обсудить в чате, когда включать видео. Доступ к камере для текста не нужен. После проверки SB3 технология SFrame отдельно защищает звук и видео. Если хотя бы один поток нельзя защитить, видеозвонок не начнётся."
                ],
                [
                    "Что делать, если я отклонил запрос камеры?",
                    "Откройте настройки доступа для этого сайта в браузере и разрешите камеру. Если потребуется перезагрузка страницы, предупредите собеседника о возможном разрыве связи."
                ]
            ],
            "faqTitle": "Перед включением камеры",
            "eyebrow": "Видеозвонки в браузере",
            "facts": [
                "Без аккаунта",
                "Сначала чат, потом видео",
                "Камера по запросу"
            ],
            "tablet": "На планшете у бабушки",
            "invite": "Приглашение",
            "readCode": "Прочитайте вслух каждую цифру по порядку",
            "subtitle": "Три короткие фразы помогут перейти от обычного звонка к видео.",
            "stepTitles": [
                "Отправьте приглашение",
                "Сверьте код",
                "Включите видео"
            ],
            "fixTitle": "Если что-то пошло не так",
            "fixes": [
                [
                    "Вместо видео чёрный экран",
                    "Закройте приложения, которые могут использовать камеру. Проверьте, разрешён ли доступ к ней в браузере."
                ],
                [
                    "Картинка замирает",
                    "Выключите видео и продолжайте разговор голосом. Когда связь улучшится, снова включите камеру."
                ]
            ]
        },
        ...comparisons.ru
    },
    "en": {
        "encrypted-file-transfer": {
            "label": "Encrypted file transfer",
            "title": "Encrypted File Transfer Without a Cloud Upload",
            "description": "Send a PDF, photo or ZIP file from one browser to another without an account. Check file size limits and see how the recipient approves a transfer.",
            "heading": [
                "Send a file",
                "without a cloud upload"
            ],
            "lead": "“Can you send the signed copy without putting it on a shared drive?” If the other person is online, send it straight from your browser to theirs. There is no download link to revoke afterwards.",
            "table": [
                [
                    "Format",
                    "Example",
                    "Limit"
                ],
                [
                    "PDF",
                    "Contract",
                    "50 MB"
                ],
                [
                    "JPG, PNG",
                    "Photo",
                    "25 MB"
                ],
                [
                    "TXT",
                    "Notes",
                    "10 MB"
                ],
                [
                    "ZIP",
                    "Archive",
                    "100 MB"
                ]
            ],
            "stepsTitle": "What the recipient sees",
            "steps": [
                [
                    "Connect both browsers",
                    "Create an invitation and send it privately. Your recipient selects Join, pastes the invitation and sends back a response. Paste that response in your original tab."
                ],
                [
                    "A filename before a single page",
                    "Compare the safety code on a separate trusted call first. Then check what your colleague will see when you select the file. Would you accept a document named Contract_old.pdf? Agree on the filename and size."
                ],
                [
                    "The document, once they accept",
                    "The contents stay on your device until your colleague accepts. Keep both tabs open while the file travels. Before you leave, ask them to open the PDF and check that the signature page made it through."
                ]
            ],
            "focus": "Why was my 60 MB PDF rejected?",
            "paragraphs": [
                "The limit depends on the file type. PDFs have a 50 MB ceiling. For a scanned report, try exporting at a lower resolution or splitting the pages into smaller documents."
            ],
            "reference": [
                "faq",
                "File transfer details"
            ],
            "faq": [
                [
                    "Can someone download the file tomorrow?",
                    "Only if you reconnect and send it then. SecureBit does not keep an inbox of files for later pickup."
                ],
                [
                    "What if the connection drops?",
                    "Ask whether the complete document arrived. If it did not, reconnect, compare the new code and send it again. A fresh SB3 session uses new keys. File chunks also have their own layer of AES-256-GCM encryption."
                ],
                [
                    "Does closing the tab delete downloaded copies?",
                    "No. The recipient controls their saved copy. Review comments, hidden metadata and extra pages before you send a document."
                ]
            ],
            "faqTitle": "After you press Send",
            "eyebrow": "Encrypted file transfer",
            "facts": [
                "No account",
                "No cloud copy",
                "Recipient accepts first"
            ],
            "ask": "Can this file be sent?",
            "limits": "Size limits",
            "limitNote": "The limit depends on the file type.",
            "allowed": "Can be sent.",
            "rejected": "Rejected.",
            "reasons": [
                "Within the 50 MB limit for PDF.",
                "Over the 50 MB limit for PDF. Lower the scan resolution or split it.",
                "Within the 100 MB limit for ZIP.",
                "Programs and scripts are blocked regardless of size."
            ],
            "subtitle": "The recipient sees the name and size before deciding whether to accept the file.",
            "warning": "File rejected",
            "todo": [
                "Check that signatures and fine print are still legible.",
                "Do not re-export a digitally signed original.",
                "Agree on another way to send the original intact."
            ]
        },
        "video-call-without-registration": {
            "label": "Browser video calls",
            "title": "Video Call Without Registration or an App Download",
            "description": "Make a one-to-one browser video call with SecureBit. Exchange an invitation, verify your contact and check camera and microphone access on your device.",
            "heading": [
                "Make a video call",
                "without signing up"
            ],
            "lead": "Grandma has the site open on her tablet and asks when she will see you. Stay on the phone for the first part. It makes the move to video easier.",
            "stepsTitle": "Talk someone through their first video call",
            "steps": [
                [
                    "“I’ll send you an invitation. Send me the reply.”",
                    "Create an invitation. Ask her to open Join a channel and paste your code. She sends the response back to you. Enter it in the tab where you started."
                ],
                [
                    "“Read me the code on your screen.”",
                    "If you are already on a trusted phone call, compare every character out loud. Both of you confirm the match. You can now end the phone call to free up the microphone."
                ],
                [
                    "“Now I’ll call you in the chat.”",
                    "Select video and allow camera and microphone access. Explain that the browser asks permission to use the hardware and the chat asks her to accept your call. She may see both prompts."
                ]
            ],
            "focus": "They see you but hear nothing",
            "paragraphs": [
                "Check the mute control and the microphone permission for this site. If you connected a headset after opening the browser, check which input the device is using."
            ],
            "reference": [
                "calls",
                "How calls work"
            ],
            "faq": [
                [
                    "Is sending one link enough?",
                    "The invitation starts the exchange. The host still needs the response from the person joining to complete the connection."
                ],
                [
                    "Can we text first?",
                    "Yes. Once you verify the code, agree on a time to switch on video. Text messages do not require camera access. After SB3 verification, SFrame protects audio and video separately. If either track cannot be protected, the video call will not start."
                ],
                [
                    "What if I denied camera access?",
                    "Open the site permissions in your browser and allow the camera. If your browser asks you to reload, tell the other person you may need to reconnect."
                ]
            ],
            "faqTitle": "Before you turn the camera on",
            "eyebrow": "Video calls in the browser",
            "facts": [
                "No account",
                "Text first, video when ready",
                "Camera only when you ask"
            ],
            "tablet": "On their tablet",
            "invite": "Invite",
            "readCode": "Read it aloud, digit by digit",
            "subtitle": "Three things to say, in this order.",
            "stepTitles": [
                "Send an invitation",
                "Compare the code",
                "Turn on video"
            ],
            "fixTitle": "When something goes wrong",
            "fixes": [
                [
                    "The picture is blank",
                    "Close other apps that are using the camera."
                ],
                [
                    "The picture keeps freezing",
                    "Carry on by voice. You can turn video back on when the connection improves."
                ]
            ]
        },
        ...comparisons.en
    }
};
