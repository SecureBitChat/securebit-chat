// English guides. Keep the short navigation labels in config/chat-guides.json
// so the messenger never needs to download this copy.
module.exports = {
    "encrypted-chat": {
        "title": "End-to-End Encrypted Chat in Your Browser",
        "description": "Start an encrypted chat with SecureBit. Learn how to verify the safety code together, share files and understand what end-to-end encryption protects.",
        "heading": [
            "Six digits match.",
            "Is that enough?"
        ],
        "lead": "SecureBit shows a seven-digit safety code on both screens. It only protects you if you compare every digit. Try it on the example.",
        "stepsTitle": "How to check a safety code",
        "steps": [
            [
                "Look at both screens",
                "In the same room? Put the two screens side by side and read them digit by digit."
            ],
            [
                "Or call them yourself",
                "Dial a number you have used with this person before. They read the code aloud, you check every digit."
            ],
            [
                "Both confirm",
                "Enter the code you checked. When both of you confirm, the chat opens for messages and files."
            ]
        ],
        "focus": "“Only the last digit is different.”",
        "paragraphs": [
            "Decline the match. You may be in two separate sessions, with someone sitting between them."
        ],
        "reference": [
            "cryptography",
            "How message encryption works"
        ],
        "faq": [
            [
                "Can we just exchange screenshots of the code?",
                "No. Someone who can replace your invitation may also be able to replace an image. Compare in person, or on a call to a number you have used with this person before."
            ],
            [
                "What happens to the encryption keys?",
                "The two browsers set up session keys and derive a fresh key for every message with a Double Ratchet. You do not create a password and you never exchange private keys. SB3 combines P-384 ECDH with ML-KEM-1024 and requires both ECDSA and ML-DSA-87 signatures.",
                "cryptography"
            ],
            [
                "Can I recall a contract after it was downloaded?",
                "No. A saved copy belongs to the recipient, and closing the session does not erase it. If they only need the signature page, send only that page."
            ]
        ],
        "faqTitle": "Where does the protection end?",
        "eyebrow": "Encrypted chat in your browser",
        "facts": [
            "No account",
            "No phone number",
            "Double Ratchet keys"
        ],
        "sample": "Example safety code",
        "ask": "Do these codes match?",
        "options": [
            "They match",
            "They don’t match"
        ],
        "wrong": [
            "Look at the last digit.",
            "3 is not 8. Confirming this would accept a connection you have not verified."
        ],
        "correct": [
            "Correct.",
            "One digit is enough to decline. Disconnect and start again."
        ],
        "sub": "After you exchange an invitation and a response, each browser shows a code.",
        "warning": "When it does not match",
        "todo": [
            "Disconnect.",
            "Reach your contact through a channel you already trust.",
            "Start again and compare the whole new code."
        ],
        "session": "Session",
        "caption": "Two sessions give two codes. Comparing them outside the chat exposes it.",
        "crypto": "How message encryption works"
    },
    "chat-without-registration": {
        "title": "Chat Without Registration or an App Download",
        "description": "Start a free browser chat without registration, email or a password. Follow the invitation and response steps, and learn what happens when you close the tab.",
        "heading": [
            "Chat without",
            "registration"
        ],
        "lead": "You each sent an invitation and now you are both waiting? You picked the same role. One of you creates the invitation, the other joins it.",
        "stepsTitle": "One conversation, two screens",
        "steps": [
            [
                "Create the invitation",
                "Choose “Generate keys & invitation”, send it to Sam privately and keep the tab open for the reply."
            ],
            [
                "Join it",
                "Switch to “Join a channel”, set your own invitation aside, paste Alex’s and select Connect. In the same room you can scan Alex’s QR code instead."
            ],
            [
                "Return the response and compare",
                "Sam sends the generated response to Alex, who enters it in the original tab. Compare the safety codes in person or on a separate call."
            ]
        ],
        "focus": "Send this with your invitation",
        "paragraphs": [
            "Open SecureBit, choose “Join a channel” and paste my invitation. Send me the response it gives you and keep the tab open.",
            "Before signing off, agree where to meet next time. There is no account inbox to come back to."
        ],
        "reference": [
            "faq",
            "Read the setup FAQ"
        ],
        "faq": [
            [
                "Which code goes back to the host?",
                "Send the response generated after joining. The safety code you see later is for both people to compare. It does not belong in the response field."
            ],
            [
                "Why did my invitation stop working?",
                "An SB3 invitation expires within 10 minutes. Keep the original tab open. If time runs out, create a new invitation and ask for a fresh answer."
            ],
            [
                "Can I join without a camera?",
                "Yes. Copy the full invitation and paste it under Join. The other person can also paste your response. You can use text chat without granting camera access."
            ]
        ],
        "faqTitle": "Still waiting for a reply?",
        "eyebrow": "No account, no app download",
        "how": "See the three steps",
        "facts": [
            "No email",
            "No password",
            "Runs in the browser"
        ],
        "roles": [
            "Alex",
            "Sam",
            "Both"
        ],
        "subtitle": "Alex starts, Sam joins, then one reply goes back.",
        "safety": "How to check a safety code",
        "hint": "Select the message to copy it."
    },
    "p2p-chat": {
        "title": "P2P Chat with WebRTC and TURN Relays",
        "description": "Use P2P chat in your browser. See how WebRTC connects two devices, when a TURN relay helps and what a direct connection reveals about your network.",
        "heading": [
            "P2P chat",
            "with WebRTC"
        ],
        "lead": "The same two laptops connected at home yesterday. Today one is on office Wi-Fi and the chat stalls after the invitation exchange. The first clue is where the connection stopped.",
        "stepsTitle": "What do you see on screen?",
        "steps": [
            [
                "The invitation was rejected",
                "Check whether you copied the whole invitation and whether it is less than 10 minutes old. The browser needs a valid invitation before it can try a route."
            ],
            [
                "The response went through but you are still waiting",
                "Check that both tabs are still open. If permitted on your network, start a fresh session on a different connection. A successful test on mobile data helps narrow the problem to the original network."
            ],
            [
                "Only relay mode fails",
                "Relay-only mode rules out direct paths. Check that both sides can reach the TURN service and that the credentials are still valid. Exchange a fresh invitation and response after changing the settings."
            ]
        ],
        "focus": "Direct connection or relay?",
        "paragraphs": [
            "To use relay only, configure TURN and select the mode before creating or joining a session."
        ],
        "reference": [
            "configuration",
            "Explore network settings"
        ],
        "faq": [
            [
                "Does P2P chat work behind a firewall?",
                "It depends on the network. Some firewalls prevent direct connections. A reachable TURN relay may help if both networks allow traffic to it."
            ],
            [
                "Can I send a message to an offline peer?",
                "Both browsers need a live connection for delivery. SecureBit has no central mailbox to hold messages for an offline recipient."
            ],
            [
                "What is the difference between STUN and TURN?",
                "STUN helps discover how a browser appears on the network. TURN carries traffic between peers when they need a relay. Only the latter forwards the conversation’s encrypted packets. SB3 protects messages on either route. A TURN relay never needs your chat keys."
            ]
        ],
        "faqTitle": "What happens on the network?",
        "eyebrow": "Peer to peer in the browser",
        "cta": "Find where it stopped",
        "facts": [
            "No central mailbox",
            "Direct or relay",
            "Encrypted content"
        ],
        "routeTitle": "The route",
        "tabs": [
            "Direct",
            "Relay only",
            "Blocked"
        ],
        "nodes": [
            "home",
            "other network",
            "relay",
            "direct path"
        ],
        "routes": [
            [
                "Works between many home networks.",
                "Each side may see the other’s public IP address."
            ],
            [
                "Your IP address is hidden from the other person.",
                "The relay sees addresses and timing, not the content."
            ],
            [
                "The network blocks direct traffic.",
                "Check TURN under Advanced settings."
            ]
        ],
        "subtitle": "Pick the point where the connection stopped.",
        "settings": "Explore network settings",
        "comparison": [
            [
                "How data travels",
                "Straight from one browser to the other",
                "Through a TURN server"
            ],
            [
                "Your public IP address",
                "The other person may see it",
                "Hidden from the other person"
            ],
            [
                "Network details",
                "No relay in the path",
                "The relay sees addresses and traffic timing"
            ],
            [
                "Message content",
                "Encrypted",
                "Stays encrypted"
            ],
            [
                "What you need",
                "Networks that allow direct traffic",
                "A TURN server reachable by both sides"
            ]
        ]
    },
    "chat-without-phone-number": {
        "title": "Chat Without a Phone Number or SMS Verification",
        "description": "Use SecureBit to chat without a phone number, SIM card or SMS code. Exchange invitations on Wi-Fi and check what your contact can see.",
        "heading": [
            "Chat without",
            "a phone number"
        ],
        "lead": "A photographer at an event offers you two pictures. You have a tablet on Wi-Fi and would rather keep your number private. You can swap the photos right at the table.",
        "stepsTitle": "What might give away your details?",
        "steps": [
            [
                "At the table",
                "Show the photographer your invitation QR code. They scan it and show you the response to scan in return. Compare the safety codes side by side. Neither of you needs to open an address book."
            ],
            [
                "After you have gone home",
                "You can send the codes in a private conversation. Check your profile as the other person would see it. Your work email might identify your employer, and the automatic signature might include your mobile number."
            ],
            [
                "Inside the picture",
                "Open the photo information panel. If it includes location coordinates you would rather keep private, share a copy without location data. Check the picture itself for details like a name badge on the table."
            ]
        ],
        "focus": "What if you want another shot tomorrow?",
        "paragraphs": [
            "You cannot look each other up by number here. Before closing the tab, agree on a way to ask for the original later. The photographer might have a public work address for requests.",
            "A direct connection can expose your IP address to the other person. A conversation without a phone number can still reveal who you are."
        ],
        "reference": [
            "use-policy",
            "Read about privacy limits"
        ],
        "faq": [
            [
                "Can I use a tablet without a SIM card?",
                "Yes. You need an internet connection and a supported browser on both devices. You can start or join a session over Wi-Fi."
            ],
            [
                "Can someone find me by searching for my number?",
                "SecureBit has no phone-number directory. A person needs an invitation exchange with you to set up a chat. Keep invitation codes out of public posts."
            ],
            [
                "Is a safety code the same as an SMS code?",
                "No. Both devices calculate a code for the session. Compare it directly with the other person. SecureBit does not send this code to a telephone number. The seven digits identify this SB3 session and change when you reconnect."
            ]
        ],
        "faqTitle": "Using a tablet without a SIM",
        "eyebrow": "No SIM card, no SMS code",
        "cta": "What can give you away",
        "facts": [
            "No number directory",
            "Works over Wi-Fi",
            "QR invitation"
        ],
        "question": "Your number is private. And this?",
        "hint": "Remove the identifying details from this example.",
        "fields": [
            "Sender address",
            "Automatic email signature",
            "Photo location",
            "Visible in the picture"
        ],
        "badge": "Name badge",
        "remove": "Remove",
        "removed": "Removed",
        "subtitle": "Leaving out your number is only part of it.",
        "limit": "Privacy limit",
        "policy": "Read about privacy limits",
        "ip": "A direct connection may show your IP address to the other person."
    }
};
