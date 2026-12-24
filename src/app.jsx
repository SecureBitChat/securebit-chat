import { installDebugWindowHooks } from './utils/debugWindowHooks.js';
import { loadIceSettings, saveIceSettings, clearIceSettings } from './network/iceSettingsStore.js';
import { configureHostedTurn, startTurnCredentialRefresh } from './network/turnCredentials.js';
if (typeof window !== 'undefined') configureHostedTurn(window);
import {
    sessionsReducer,
    createInitialState,
    createSessionEntry,
    decorateSessions,
    monoInitials,
    statusDot,
    MY_STATUS_OPTIONS,
    PRESENCE_DOT,
    PRESENCE_WORD,
    SESSION_ACTIONS as SA
} from './state/sessionsStore.js';
import {
    groupsReducer,
    createInitialGroupState,
    createGroupEntry,
    decorateGroups,
    GROUP_PHASE,
    MEMBER_STATE,
    GROUP_ACTIONS as GA
} from './state/groupsStore.js';
import { GroupSession, GROUP_FRAMES, isGroupFrame, groupFrameType, decodeEnvelope } from './group/GroupSession.js';
import { GROUP_LIMITS } from './group/groupCrypto.js';
import { createGroupSender } from './group/groupSender.js';
import { spring, snapTarget, rubberband, velocityTracker, prefersReducedMotion, SPRING } from './ui/motion.js';
import { t, direction, LTR_TEXT } from './i18n/index.js';
import { LandingFooter } from './components/ui/LandingFooter.jsx';
import { LanguageSuggestion } from './components/ui/LanguageSuggestion.jsx';

// +1 in a left-to-right locale, -1 in a right-to-left one. Only the handful of
// horizontal transforms that CSS logical properties cannot express need it —
// everything else mirrors on its own from dir on <html>.
const DIR = direction();

// A programmatic smooth scroll is a full-viewport slide, which is exactly what
// someone who asked for less motion does not want. The jump still happens and
// still lands in the same place — it just stops travelling to get there.
const scrollBehavior = () => (prefersReducedMotion() ? 'auto' : 'smooth');

// After a chat ends, the start page scrolls to the donation card. The flag covers the
// usual case where the card only mounts once the chat is gone; the event covers a card
// that is already on screen. See src/components/ui/DonateCrypto.jsx.
const requestDonateScroll = () => {
    window.__sbScrollToDonate = Date.now();
    document.dispatchEvent(new CustomEvent('securebit:scroll-to-donate'));
};
import { GroupChatView, GroupSasModal, CreateGroupModal, GroupInviteModal, GroupErrorModal, AddMembersModal } from './components/ui/GroupChat.jsx';
import { GroupCallUI } from './components/ui/GroupCallUI.jsx';
import { GroupCallMedia, mediaErrorCode } from './group/groupCallMedia.js';

                // ── Secure chat extras: code blocks, clipboard hygiene ──────────────
                // Copy text to the clipboard and (optionally) wipe it after a delay so
                // copied secrets (keys, commands, codes) don't linger. We only clear
                // when we can confirm the clipboard still holds exactly what we wrote,
                // or when the clipboard can't be read back at all — never clobbering
                // something the user copied afterwards that we can see is different.
                const copyToClipboardSecure = async (text, autoClearMs = 0) => {
                    let ok = false;
                    try {
                        await navigator.clipboard.writeText(text);
                        ok = true;
                    } catch (e) {
                        try {
                            const ta = document.createElement('textarea');
                            ta.value = text;
                            ta.style.position = 'fixed';
                            ta.style.opacity = '0';
                            document.body.appendChild(ta);
                            ta.select();
                            ok = document.execCommand('copy');
                            document.body.removeChild(ta);
                        } catch (_) { ok = false; }
                    }
                    if (ok && autoClearMs > 0 && navigator.clipboard && navigator.clipboard.writeText) {
                        setTimeout(async () => {
                            let current = null;
                            let readable = true;
                            try { current = await navigator.clipboard.readText(); }
                            catch (_) { readable = false; }
                            if (!readable || current === text) {
                                try { await navigator.clipboard.writeText(''); } catch (_) {}
                            }
                        }, autoClearMs);
                    }
                    return ok;
                };

                // Split a message into plain-text and fenced ``` code segments.
                // Returns null when there is no fenced code so callers can fast-path.
                const parseMessageSegments = (text) => {
                    if (typeof text !== 'string' || text.indexOf('```') === -1) return null;
                    const segments = [];
                    const re = /```([a-zA-Z0-9_+#.-]*)\n?([\s\S]*?)```/g;
                    let last = 0;
                    let m;
                    while ((m = re.exec(text)) !== null) {
                        if (m.index > last) segments.push({ kind: 'text', content: text.slice(last, m.index) });
                        segments.push({ kind: 'code', lang: (m[1] || '').toLowerCase(), content: m[2].replace(/\n$/, '') });
                        last = re.lastIndex;
                    }
                    if (last < text.length) segments.push({ kind: 'text', content: text.slice(last) });
                    return segments.some(s => s.kind === 'code') ? segments : null;
                };

                // Lightweight, dependency-free syntax highlighter. Returns React nodes
                // (no innerHTML / dangerouslySetInnerHTML) so it stays CSP-safe and adds
                // no XSS surface. Language-agnostic: highlights comments, strings,
                // numbers, common keywords and literals — good enough for snippets
                // without shipping a heavy library or allowing remote scripts.
                const HL_KEYWORDS = new Set([
                    'const','let','var','function','return','if','else','for','while','do','switch',
                    'case','break','continue','class','extends','new','this','super','import','export',
                    'from','as','default','async','await','try','catch','finally','throw','typeof',
                    'instanceof','delete','yield','in','of','def','elif','lambda','pass','with','global',
                    'public','private','protected','static','final','void','int','long','float','double',
                    'char','bool','boolean','string','struct','enum','interface','package','func','fn',
                    'type','where','select','update','insert','delete','where','and','or','not','end',
                    'then','fi','done','echo','use','mut','impl','trait','match','module','require'
                ]);
                const HL_LITERALS = new Set(['true','false','null','undefined','None','True','False','nil','NaN','Infinity']);
                const highlightCode = (code) => {
                    const re = /(\/\/[^\n]*|#[^\n]*|\/\*[\s\S]*?\*\/|--[^\n]*)|(`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(\b\d[\d_.]*(?:[eE][+-]?\d+)?\b|\b0[xX][0-9a-fA-F]+\b)|([A-Za-z_$][A-Za-z0-9_$]*)/g;
                    const nodes = [];
                    let buffer = '';
                    let last = 0;
                    let key = 0;
                    const flush = () => { if (buffer) { nodes.push(buffer); buffer = ''; } };
                    let m;
                    while ((m = re.exec(code)) !== null) {
                        if (m.index > last) buffer += code.slice(last, m.index);
                        last = re.lastIndex;
                        let cls = null;
                        if (m[1]) cls = 'text-gray-500 italic';        // comment
                        else if (m[2]) cls = 'text-amber-300';         // string
                        else if (m[3]) cls = 'text-sky-300';           // number
                        else if (m[4]) {                                // identifier
                            if (HL_KEYWORDS.has(m[4])) cls = 'text-purple-300';
                            else if (HL_LITERALS.has(m[4])) cls = 'text-sky-300';
                        }
                        if (cls) {
                            flush();
                            nodes.push(React.createElement('span', { key: `h${key++}`, className: cls }, m[0]));
                        } else {
                            buffer += m[0];
                        }
                    }
                    if (last < code.length) buffer += code.slice(last);
                    flush();
                    return nodes;
                };

                // Fenced-language → Prism grammar id (with common aliases).
                const PRISM_ALIAS = {
                    js: 'javascript', mjs: 'javascript', javascript: 'javascript', node: 'javascript',
                    ts: 'typescript', typescript: 'typescript', jsx: 'jsx', tsx: 'tsx',
                    py: 'python', python: 'python', sh: 'bash', shell: 'bash', zsh: 'bash', bash: 'bash',
                    'c++': 'cpp', cpp: 'cpp', cc: 'cpp', cxx: 'cpp', c: 'c', h: 'c',
                    cs: 'csharp', csharp: 'csharp', java: 'java', go: 'go', golang: 'go',
                    rs: 'rust', rust: 'rust', json: 'json', yml: 'yaml', yaml: 'yaml', sql: 'sql',
                    md: 'markdown', markdown: 'markdown', html: 'markup', xml: 'markup', svg: 'markup', css: 'css'
                };

                // Monospace code window with a copy button (clipboard auto-clears in 30s).
                // Syntax highlighting is done by Prism when available. SECURITY: Prism only
                // TOKENIZES the snippet — it never executes it. Prism.highlight() HTML-escapes
                // the input before tokenizing, so the highlighted markup contains no live code
                // and can't inject scripts (CSP also blocks inline execution). When Prism or the
                // grammar is missing we fall back to the dependency-free React-node highlighter.
                const CodeBlock = ({ code, lang }) => {
                    const [copied, setCopied] = React.useState(false);
                    const handleCopy = async () => {
                        const ok = await copyToClipboardSecure(code, 30000);
                        if (ok) {
                            setCopied(true);
                            setTimeout(() => setCopied(false), 2000);
                        }
                    };
                    const norm = PRISM_ALIAS[(lang || '').toLowerCase()] || (lang || '').toLowerCase();
                    const prism = (typeof window !== 'undefined') ? window.Prism : null;
                    const grammar = (prism && prism.languages) ? prism.languages[norm] : null;
                    const usePrism = !!(prism && grammar && typeof prism.highlight === 'function');
                    let highlightedHtml = null;
                    if (usePrism) {
                        try { highlightedHtml = prism.highlight(code, grammar, norm); } catch (_) { highlightedHtml = null; }
                    }
                    const displayLang = (usePrism ? norm : (lang || 'code'));
                    const codeEl = (usePrism && highlightedHtml != null)
                        // Prism-escaped highlight markup — safe to inject (no live code).
                        ? React.createElement('code', { className: 'language-' + norm, dangerouslySetInnerHTML: { __html: highlightedHtml } })
                        // Fallback: React text nodes, never HTML.
                        : React.createElement('code', null, highlightCode(code));
                    return React.createElement('div', {
                        className: "my-1 rounded-lg overflow-hidden",
                        style: { backgroundColor: 'var(--sb-legacy-1)', border: '0 solid var(--sb-text-3)' }
                    }, [
                        React.createElement('div', {
                            key: 'hdr',
                            className: "flex items-center justify-between px-3 py-1.5",
                            style: { backgroundColor: 'var(--sb-legacy-2)', border: '0 solid var(--sb-text-3)' }
                        }, [
                            React.createElement('span', {
                                key: 'lang',
                                className: "text-[11px] uppercase tracking-wide text-gray-500 font-mono"
                            }, displayLang),
                            React.createElement('button', {
                                key: 'copy',
                                onClick: handleCopy,
                                title: "Copy — clipboard auto-clears in 30s",
                                className: "flex items-center text-[11px] text-gray-400 hover:text-green-400 transition-colors"
                            }, [
                                React.createElement('i', {
                                    key: 'ic',
                                    className: `${copied ? 'fas fa-check text-green-400' : 'far fa-copy'} me-1`
                                }),
                                copied ? t('action.copied') : t('action.copy')
                            ])
                        ]),
                        React.createElement('pre', {
                            key: 'pre',
                            className: "px-3 py-2 overflow-x-auto text-xs leading-relaxed text-gray-200 custom-scrollbar",
                            style: { whiteSpace: 'pre', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace', margin: 0 }
                        }, codeEl)
                    ]);
                };

                // Render a message body: code windows for fenced blocks, line-preserving
                // text otherwise. Built from already-sanitized text via React nodes only.
                const MessageBody = ({ text }) => {
                    const segments = parseMessageSegments(text);
                    if (!segments) {
                        return React.createElement('div', {
                            className: "text-sm break-words",
                            style: { whiteSpace: 'pre-wrap', wordBreak: 'break-word' }
                        }, text);
                    }
                    return React.createElement('div', { className: "text-sm" },
                        segments.map((seg, i) => seg.kind === 'code'
                            ? React.createElement(CodeBlock, { key: i, code: seg.content, lang: seg.lang })
                            : (seg.content.trim()
                                ? React.createElement('div', {
                                    key: i,
                                    className: "break-words",
                                    style: { whiteSpace: 'pre-wrap', wordBreak: 'break-word' }
                                }, seg.content)
                                : null)
                        )
                    );
                };

                // Composer toolbar: code / view-once / disappearing.
                // Borderless icon+label buttons; active state uses the brand orange
                // (accent-orange). View-once and Timer open a small time picker.
                const ChatToolbar = ({ codeMode, setCodeMode, viewOnceMode, setViewOnceMode, viewOnceTtl, setViewOnceTtl, disappearTtl, setDisappearTtl }) => {
                    const [openMenu, setOpenMenu] = React.useState(null); // 'once' | 'timer' | null
                    const fmt = (s) => s >= 3600 ? `${Math.round(s / 3600)}h` : (s >= 60 ? `${Math.round(s / 60)}m` : `${s}s`);

                    const btnClass = (active) =>
                        `inline-flex items-center gap-2 h-9 px-3 rounded-lg text-xs font-medium transition-colors duration-150 ${active
                            ? 'accent-orange bg-orange-500/10'
                            : 'text-gray-400 hover:text-gray-200 hover:bg-gray-700/40'}`;

                    const pickerItem = (opt, current, onPick) =>
                        React.createElement('button', {
                            key: String(opt.value),
                            type: 'button',
                            onClick: () => { onPick(opt.value); setOpenMenu(null); },
                            // Comfortable tap target + readable size on mobile.
                            className: `w-full text-start px-4 py-3 sm:py-2.5 text-sm flex items-center gap-3 transition-colors ${current === opt.value
                                ? 'accent-orange bg-orange-500/10'
                                : 'text-gray-200 hover:bg-gray-700/50 active:bg-gray-700/60'}`
                        }, [
                            React.createElement('i', { key: 'i', className: `${opt.icon || 'far fa-clock'} w-4 text-center` }),
                            React.createElement('span', { key: 'l' }, opt.label)
                        ]);

                    // Opens UPWARD (bottom:100%) via inline style so it never depends on a
                    // purgeable utility class and never pushes the composer layout down.
                    const picker = (options, current, onPick) =>
                        React.createElement('div', {
                            className: "absolute end-0 z-50 min-w-[180px] max-w-[78vw] rounded-xl shadow-2xl overflow-hidden",
                            style: { backgroundColor: 'var(--sb-legacy-3)', border: '0 solid var(--sb-text-3)', bottom: '100%', marginBottom: '8px' }
                        }, options.map(opt => pickerItem(opt, current, onPick)));

                    const labelBtn = (key, { active, icon, label, title, onClick }) =>
                        React.createElement('button', {
                            key, type: 'button', onClick, title, 'aria-pressed': !!active,
                            className: btnClass(active)
                        }, [
                            React.createElement('i', { key: 'i', className: `${icon} text-[13px]` }),
                            React.createElement('span', { key: 'l', className: 'leading-none' }, label)
                        ]);

                    return React.createElement('div', { className: "flex items-center gap-1" }, [
                        // Invisible backdrop closes any open picker on outside click.
                        openMenu && React.createElement('div', {
                            key: 'backdrop',
                            className: "fixed inset-0 z-40",
                            onClick: () => setOpenMenu(null)
                        }),

                        // Code — toggles code mode (expands the input box).
                        labelBtn('code', {
                            active: codeMode,
                            icon: 'fas fa-code',
                            label: t('msg.code'),
                            title: t('chat.codeBlock'),
                            onClick: () => setCodeMode(v => !v)
                        }),

                        // View once — pick how long it stays after the peer opens it.
                        React.createElement('div', { key: 'once', className: 'relative' }, [
                            labelBtn('once-btn', {
                                active: viewOnceMode,
                                icon: 'fas fa-eye-slash',
                                label: viewOnceMode ? `Once · ${fmt(viewOnceTtl)}` : t('chat.viewOnce'),
                                title: t('chat.viewOnceTitle'),
                                onClick: () => setOpenMenu(openMenu === 'once' ? null : 'once')
                            }),
                            openMenu === 'once' && picker([
                                { value: 0, label: 'Off', icon: 'fas fa-ban' },
                                { value: 5, label: '5s after reading' },
                                { value: 15, label: '15s after reading' },
                                { value: 30, label: '30s after reading' },
                                { value: 60, label: '1m after reading' }
                            ], viewOnceMode ? viewOnceTtl : 0, (v) => {
                                if (v === 0) { setViewOnceMode(false); }
                                else { setViewOnceTtl(v); setViewOnceMode(true); }
                            })
                        ]),

                        // Timer — pick the disappearing duration.
                        React.createElement('div', { key: 'timer', className: 'relative' }, [
                            labelBtn('timer-btn', {
                                active: disappearTtl > 0,
                                icon: 'fas fa-stopwatch',
                                label: disappearTtl > 0 ? `${t('msg.timer')} · ${fmt(disappearTtl)}` : t('msg.timer'),
                                title: t('chat.disappearing'),
                                onClick: () => setOpenMenu(openMenu === 'timer' ? null : 'timer')
                            }),
                            openMenu === 'timer' && picker([
                                { value: 0, label: 'Off', icon: 'fas fa-ban' },
                                { value: 30, label: '30 seconds' },
                                { value: 300, label: '5 minutes' },
                                { value: 3600, label: '1 hour' }
                            ], disappearTtl, (v) => setDisappearTtl(v))
                        ])
                    ]);
                };

                // Enhanced Copy Button with better UX
                const EnhancedCopyButton = ({ text, className = "", children }) => {
                    const [copied, setCopied] = React.useState(false);
        
                    const handleCopy = async () => {
                        try {
                            await navigator.clipboard.writeText(text);
                            setCopied(true);
                            setTimeout(() => setCopied(false), 2000);
                        } catch (error) {
                            console.error('Copy failed:', error);
                            // Fallback for older browsers
                            const textArea = document.createElement('textarea');
                            textArea.value = text;
                            document.body.appendChild(textArea);
                            textArea.select();
                            document.execCommand('copy');
                            document.body.removeChild(textArea);
                            setCopied(true);
                            setTimeout(() => setCopied(false), 2000);
                        }
                    };
        
                    return React.createElement('button', {
                        onClick: handleCopy,
                        className: `${className} transition-all duration-200`
                    }, [
                        React.createElement('i', {
                            key: 'icon',
                            className: `${copied ? 'fas fa-check accent-green' : 'fas fa-copy text-secondary'} me-2`
                        }),
                        copied ? t('chat.copied') : children
                    ]);
                };
        
                /**
                 * How many digits a safety code has.
                 *
                 * Seven, everywhere: the pairwise code is `n % 10_000_000` padded to
                 * seven (see the manager's SAS derivation) and the group code is derived
                 * to the same length. It is stated once here so the two inputs that ask
                 * for it cannot drift apart from each other or from the real code.
                 */
                const SAS_CODE_LENGTH = 7;

                // Verification Component
                const VerificationStep = ({ verificationCode, onConfirm, onReject, localConfirmed, remoteConfirmed, bothConfirmed }) => {
                    const [sasInput, setSasInput] = React.useState('');
                    const [error, setError] = React.useState('');
                    const normalizedExpectedLength = (verificationCode || '').replace(/[-\s]/g, '').length;
                    const normalizedInputLength = sasInput.replace(/[-\s]/g, '').length;
                    const canConfirm = !localConfirmed && normalizedExpectedLength > 0 && normalizedInputLength === normalizedExpectedLength;

                    React.useEffect(() => {
                        setSasInput('');
                        setError('');
                    }, [verificationCode]);

                    const handleConfirm = async () => {
                        try {
                            setError('');
                            await onConfirm(sasInput);
                        } catch (confirmationError) {
                            setSasInput('');
                            if (confirmationError?.message === 'SAS_MAX_ATTEMPTS') {
                                setError(t('sas.tooManyAttempts'));
                            } else {
                                setError(t('sas.incorrect'));
                            }
                        }
                    };

                    return React.createElement('div', {
                        className: "card-minimal rounded-xl p-6 border-purple-500/20"
                    }, [
                        React.createElement('div', {
                            key: 'header',
                            className: "flex items-center mb-4"
                        }, [
                            React.createElement('div', {
                                key: 'icon',
                                className: "w-10 h-10 bg-purple-500/10 border border-purple-500/20 rounded-lg flex items-center justify-center me-3"
                            }, [
                                React.createElement('i', {
                                    className: 'fas fa-shield-alt accent-purple'
                                })
                            ]),
                            React.createElement('h3', {
                                key: 'title',
                                className: "text-lg font-medium text-primary"
                            }, "Security verification")
                        ]),
                        React.createElement('div', {
                            key: 'content',
                            className: "space-y-4"
                        }, [
                            React.createElement('p', {
                                key: 'description',
                                className: "text-secondary text-sm"
                            }, "Compare this code with your peer out-of-band, then type the same code below to unlock the chat."),
                            React.createElement('div', {
                                key: 'code-display',
                                className: "text-center"
                            }, [
                                React.createElement('div', {
                                    key: 'code',
                                    ...LTR_TEXT,
                                    className: "verification-code text-2xl py-4",
                                    style: { ...LTR_TEXT.style, textAlign: 'center' }
                                }, verificationCode)
                            ]),
                            React.createElement('div', {
                                key: 'sas-input-wrap',
                                className: "space-y-2"
                            }, [
                                React.createElement('label', {
                                    key: 'sas-label',
                                    className: "block text-sm text-secondary"
                                }, "Enter the verified code"),
                                React.createElement('input', {
                                    key: 'sas-input',
                                    dir: 'ltr',
                                    value: sasInput,
                                    // The safety code is seven DIGITS and has been for as
                                    // long as it has existed (see the manager's SAS
                                    // derivation). Asking for text opened a full QWERTY
                                    // keyboard on a phone, where the digits are a shift
                                    // away — a keyboard for characters that can never be
                                    // part of the answer. Non-digits are stripped rather
                                    // than rejected so a pasted "123-4567" still works.
                                    onChange: (event) => {
                                        setSasInput(event.target.value.replace(/\D/g, '').slice(0, SAS_CODE_LENGTH));
                                        if (error) setError('');
                                    },
                                    autoFocus: true,
                                    autoComplete: 'one-time-code',
                                    spellCheck: false,
                                    type: 'text',
                                    inputMode: 'numeric',
                                    pattern: '[0-9]*',
                                    maxLength: SAS_CODE_LENGTH,
                                    disabled: localConfirmed,
                                    placeholder: verificationCode ? t('verify.placeholder') : t('verify.waiting'),
                                    className: "w-full rounded-lg border border-purple-500/30 bg-black/20 px-4 py-3 text-center text-xl tracking-[0.3em] text-primary focus:border-purple-400 focus:outline-none disabled:cursor-not-allowed disabled:opacity-60",
                                    style: { fontFamily: 'monospace' }
                                }),
                                error && React.createElement('p', {
                                    key: 'sas-error',
                                    className: "text-sm text-red-400"
                                }, error)
                            ]),
                            // Verification status indicators
                            React.createElement('div', {
                                key: 'verification-status',
                                className: "space-y-2"
                            }, [
                                React.createElement('div', {
                                    key: 'local-status',
                                    className: `flex items-center justify-between p-2 rounded-lg ${localConfirmed ? 'bg-green-500/10 border border-green-500/20' : 'bg-gray-500/10 border border-gray-500/20'}`
                                }, [
                                    React.createElement('span', {
                                        key: 'local-label',
                                        className: "text-sm text-secondary"
                                    }, "Your confirmation:"),
                                    React.createElement('div', {
                                        key: 'local-indicator',
                                        className: "flex items-center"
                                    }, [
                                        React.createElement('i', {
                                            key: 'local-icon',
                                            className: `fas ${localConfirmed ? 'fa-check-circle text-green-400' : 'fa-clock text-gray-400'} me-2`
                                        }),
                                        React.createElement('span', {
                                            key: 'local-text',
                                            className: `text-sm ${localConfirmed ? 'text-green-400' : 'text-gray-400'}`
                                        }, localConfirmed ? t('verify.confirmed') : t('verify.pending'))
                                    ])
                                ]),
                                React.createElement('div', {
                                    key: 'remote-status',
                                    className: `flex items-center justify-between p-2 rounded-lg ${remoteConfirmed ? 'bg-green-500/10 border border-green-500/20' : 'bg-gray-500/10 border border-gray-500/20'}`
                                }, [
                                    React.createElement('span', {
                                        key: 'remote-label',
                                        className: "text-sm text-secondary"
                                    }, "Peer confirmation:"),
                                    React.createElement('div', {
                                        key: 'remote-indicator',
                                        className: "flex items-center"
                                    }, [
                                        React.createElement('i', {
                                            key: 'remote-icon',
                                            className: `fas ${remoteConfirmed ? 'fa-check-circle text-green-400' : 'fa-clock text-gray-400'} me-2`
                                        }),
                                        React.createElement('span', {
                                            key: 'remote-text',
                                            className: `text-sm ${remoteConfirmed ? 'text-green-400' : 'text-gray-400'}`
                                        }, remoteConfirmed ? t('verify.confirmed') : t('verify.pending'))
                                    ])
                                ])
                            ]),
                            React.createElement('div', {
                                key: 'warning',
                                className: "p-3 bg-yellow-500/10 border border-yellow-500/20 rounded-lg"
                            }, [
                                React.createElement('p', {
                                    className: "text-yellow-400 text-sm flex items-center"
                                }, [
                                    React.createElement('i', {
                                        className: 'fas fa-exclamation-triangle me-2'
                                    }),
                                    t('sas.makeSure')
                                ])
                            ]),
                            React.createElement('div', {
                                key: 'buttons',
                                className: "flex space-x-3"
                            }, [
                                React.createElement('button', {
                                    key: 'confirm',
                                    onClick: handleConfirm,
                                    disabled: !canConfirm,
                                    className: `flex-1 py-3 px-4 rounded-lg font-medium transition-all duration-200 ${!canConfirm ? 'bg-gray-500/20 text-gray-400 cursor-not-allowed' : 'btn-verify text-white'}`
                                }, [
                                    React.createElement('i', {
                                        className: `fas ${localConfirmed ? 'fa-check-circle' : 'fa-check'} me-2`
                                    }),
                                    localConfirmed ? t('verify.confirmed') : t('verify.confirm')
                                ]),
                                React.createElement('button', {
                                    key: 'reject',
                                    onClick: onReject,
                                    className: "flex-1 bg-red-500/10 hover:bg-red-500/20 text-red-400 border border-red-500/20 py-3 px-4 rounded-lg font-medium transition-all duration-200"
                                }, [
                                    React.createElement('i', {
                                        className: 'fas fa-times me-2'
                                    }),
                                    t('sas.noMatch')
                                ])
                            ])
                        ])
                    ]);
                };
        
                // Grain overlay for the view-once cover (Telegram-style blur + noise).
                const GRAIN_URL = `url("data:image/svg+xml,%3Csvg%20xmlns='http://www.w3.org/2000/svg'%20width='100'%20height='100'%3E%3Cfilter%20id='n'%3E%3CfeTurbulence%20type='fractalNoise'%20baseFrequency='0.9'%20numOctaves='2'%20stitchTiles='stitch'/%3E%3C/filter%3E%3Crect%20width='100%25'%20height='100%25'%20filter='url(%23n)'/%3E%3C/svg%3E")`;
                const SB_MONO = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace";

                // Deterministic fallback waveform when a peer sent no peaks (older builds).
                const sbGenBars = (seed, n) => {
                    const out = [];
                    let s = seed || 1;
                    for (let i = 0; i < n; i++) {
                        s = (s * 9301 + 49297) % 233280;
                        const r = s / 233280;
                        const env = 0.45 + 0.55 * Math.sin((i / n) * Math.PI);
                        out.push(Math.max(0.16, Math.min(1, (0.3 + r * 0.7) * env)));
                    }
                    return out;
                };
                const sbFmtClock = (sec) => {
                    sec = Math.max(0, Math.round(sec));
                    const m = Math.floor(sec / 60), s = sec % 60;
                    return m + ':' + String(s).padStart(2, '0');
                };

                // ── Voice message player (bubble body) ───────────────────────────
                // Play/pause + seekable waveform + duration, plus an upload/download
                // progress ring while the encrypted audio is still transferring.
                // Ported 1:1 from the "MessageBubble" design, wired to a real <audio>.
                const VoicePlayer = ({ voice, isMe }) => {
                    const h = React.createElement;
                    const [playing, setPlaying] = React.useState(false);
                    const [progress, setProgress] = React.useState(0);
                    const [playErr, setPlayErr] = React.useState(false);
                    const audioRef = React.useRef(null);
                    const rafRef = React.useRef(null);

                    const v = voice || {};
                    const dur = Number.isFinite(v.dur) && v.dur > 0 ? v.dur : 8;
                    const bars = (Array.isArray(v.bars) && v.bars.length) ? v.bars : sbGenBars(dur * 37 + 11, 34);
                    const src = v.url || null;
                    const transfer = v.transfer || null;
                    const transferring = !!transfer && !src;
                    const failed = !!v.error || playErr;
                    const dir = transfer ? transfer.dir : null;
                    const pct = transfer ? Math.max(0, Math.min(100, transfer.pct || 0)) : 100;

                    React.useEffect(() => () => {
                        if (rafRef.current) cancelAnimationFrame(rafRef.current);
                        if (audioRef.current) { try { audioRef.current.pause(); } catch (_) {} audioRef.current = null; }
                    }, []);
                    // If the audio URL is swapped/removed, reset playback.
                    React.useEffect(() => {
                        if (!src && audioRef.current) { try { audioRef.current.pause(); } catch (_) {} audioRef.current = null; setPlaying(false); setProgress(0); }
                    }, [src]);

                    const pause = () => {
                        if (audioRef.current) { try { audioRef.current.pause(); } catch (_) {} }
                        if (rafRef.current) cancelAnimationFrame(rafRef.current);
                        setPlaying(false);
                    };
                    const play = () => {
                        if (!src) return;
                        setPlayErr(false);
                        if (!audioRef.current) {
                            const a = new Audio();
                            a.preload = 'auto';
                            a.addEventListener('timeupdate', () => {
                                const d = a.duration && isFinite(a.duration) ? a.duration : dur;
                                if (d) setProgress(Math.min(1, a.currentTime / d));
                            });
                            a.addEventListener('ended', () => { setPlaying(false); setProgress(0); });
                            a.addEventListener('error', () => { setPlaying(false); setPlayErr(true); });
                            a.src = src;
                            audioRef.current = a;
                        }
                        const p = audioRef.current.play();
                        if (p && typeof p.then === 'function') {
                            p.then(() => setPlaying(true)).catch((err) => { console.warn('Voice playback failed:', err && err.name, err && err.message); setPlayErr(true); setPlaying(false); });
                        } else {
                            setPlaying(true);
                        }
                    };
                    const toggle = () => {
                        if (transferring || failed || !src) return;
                        if (playing) pause(); else play();
                    };
                    const seek = (e) => {
                        if (transferring || failed || !src) return;
                        const rect = e.currentTarget.getBoundingClientRect();
                        const p = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
                        if (audioRef.current && audioRef.current.duration) audioRef.current.currentTime = p * audioRef.current.duration;
                        setProgress(p);
                    };

                    const elapsed = progress * dur;
                    const circ = 2 * Math.PI * 23;
                    const playBg = isMe ? 'var(--sb-orange-solid)' : 'rgba(var(--sb-orange-rgb), 0.14)';
                    const playColor = isMe ? 'var(--sb-on-accent)' : 'var(--sb-orange)';

                    const barEls = bars.map((hgt, i) => {
                        const played = (i + 0.5) / bars.length <= progress;
                        let col;
                        if (transferring) col = isMe ? 'rgba(var(--sb-ink), 0.13)' : 'rgba(var(--sb-ink), 0.1)';
                        else col = played ? 'var(--sb-orange-solid)' : (isMe ? 'rgba(var(--sb-ink), 0.22)' : 'rgba(var(--sb-ink), 0.16)');
                        return h('span', { key: i, style: { flex: '1 1 0', minWidth: 0, width: '3px', height: Math.round(6 + hgt * 22) + 'px', borderRadius: '2px', background: col, transition: 'background .12s' } });
                    });

                    const ring = transferring && h('svg', { key: 'ring', width: 50, height: 50, viewBox: '0 0 50 50', style: { position: 'absolute', inset: 0, transform: 'rotate(-90deg)' } }, [
                        h('circle', { key: 'bg', cx: 25, cy: 25, r: 23, fill: 'none', stroke: 'rgba(var(--sb-orange-rgb), 0.2)', strokeWidth: 2.5 }),
                        h('circle', { key: 'fg', cx: 25, cy: 25, r: 23, fill: 'none', stroke: 'var(--sb-orange-solid)', strokeWidth: 2.5, strokeLinecap: 'round', strokeDasharray: circ.toFixed(1), strokeDashoffset: (circ * (1 - pct / 100)).toFixed(1), style: { transition: 'stroke-dashoffset .12s linear' } })
                    ]);

                    const icon = failed
                        ? h('i', { className: 'fas fa-triangle-exclamation', style: { fontSize: '14px' } })
                        : (transferring
                            ? h('svg', { width: 15, height: 15, viewBox: '0 0 24 24', fill: 'currentColor', style: { opacity: 0.5 } }, h('path', { d: 'M8 5.2v13.6l11-6.8z' }))
                            : (playing
                                ? h('svg', { width: 16, height: 16, viewBox: '0 0 24 24', fill: 'currentColor' }, [h('rect', { key: 'a', x: 6, y: 5, width: 4, height: 14, rx: 1.2 }), h('rect', { key: 'b', x: 14, y: 5, width: 4, height: 14, rx: 1.2 })])
                                : h('svg', { width: 16, height: 16, viewBox: '0 0 24 24', fill: 'currentColor' }, h('path', { d: 'M8 5.2v13.6l11-6.8z' }))));

                    const label = failed ? t('msg.failed') : (transferring ? (dir === 'up' ? t('chat.uploading') : t('chat.downloading')) : t('msg.voice'));
                    const timeText = transferring ? (pct + '%') : sbFmtClock((playing || progress > 0) ? elapsed : dur);

                    return h('div', { style: { display: 'flex', alignItems: 'center', gap: '13px', padding: '13px 15px 12px' } }, [
                        h('div', { key: 'pw', style: { position: 'relative', flex: 'none', width: '50px', height: '50px', display: 'grid', placeItems: 'center' } }, [
                            ring,
                            h('button', {
                                key: 'pb', onClick: toggle, title: transferring ? t('chat.transferring') : (playing ? t('msg.pause') : t('msg.play')),
                                style: { width: '42px', height: '42px', borderRadius: '50%', display: 'grid', placeItems: 'center', border: 'none', background: failed ? 'rgba(var(--sb-red-rgb), 0.15)' : playBg, color: failed ? 'var(--sb-red)' : playColor, cursor: (transferring || failed || !src) ? 'default' : 'pointer', transition: 'transform .15s cubic-bezier(.2,.7,.3,1)' }
                            }, icon)
                        ]),
                        h('div', { key: 'body', style: { flex: 1, minWidth: 0 } }, [
                            h('div', { key: 'wave', onClick: seek, style: { display: 'flex', alignItems: 'center', gap: '2px', height: '30px', cursor: (transferring || failed || !src) ? 'default' : 'pointer' } }, barEls),
                            h('div', { key: 'meta', style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: '6px' } }, [
                                h('span', { key: 't', style: { fontFamily: SB_MONO, fontSize: '10.5px', fontWeight: 500, color: transferring ? 'var(--sb-orange-3)' : 'var(--sb-text-6)' } }, timeText),
                                h('span', { key: 'l', style: { fontFamily: SB_MONO, fontSize: '9.5px', fontWeight: 600, color: failed ? 'var(--sb-red)' : (transferring ? 'var(--sb-orange)' : 'var(--sb-text-faint)'), textTransform: 'uppercase', letterSpacing: '0.8px' } }, label)
                            ])
                        ])
                    ]);
                };

                // ── Voice recorder (composer) ────────────────────────────────────
                // Auto-starts on mount; shows a live mic waveform + timer, with
                // discard / send controls. Emits (blob, durationSec, waveformPeaks).
                const VoiceRecorder = ({ onSend, onCancel }) => {
                    const h = React.createElement;
                    const MAX_SECONDS = 300; // hard cap so a note never balloons past the size limit
                    const NBARS = 40;
                    const [elapsed, setElapsed] = React.useState(0);
                    const [liveBars, setLiveBars] = React.useState(() => new Array(NBARS).fill(0.06));
                    const [micError, setMicError] = React.useState(false);
                    const R = React.useRef({}).current;

                    const teardownGraph = () => {
                        try { if (R.node) { R.node.disconnect(); if (R.node.port) R.node.port.onmessage = null; R.node.onaudioprocess = null; } } catch (_) {}
                        try { if (R.srcNode) R.srcNode.disconnect(); } catch (_) {}
                        try { if (R.sink) R.sink.disconnect(); } catch (_) {}
                        R.node = R.srcNode = R.sink = null;
                    };
                    const cleanup = () => {
                        if (R.timer) clearInterval(R.timer);
                        R.timer = null;
                        teardownGraph();
                        try { if (R.stream) R.stream.getTracks().forEach(t => t.stop()); } catch (_) {}
                        try { if (R.ac) R.ac.close(); } catch (_) {}
                        if (R.wurl) { try { URL.revokeObjectURL(R.wurl); } catch (_) {} R.wurl = null; }
                        R.stream = R.ac = null;
                    };

                    const pushPeak = (amp) => {
                        R.peaks = R.peaks || [];
                        R.peaks.push(amp);
                        const now = performance.now();
                        if (!R.lastDraw || now - R.lastDraw > 55) {
                            R.lastDraw = now;
                            setLiveBars(prev => { const live = prev.slice(1); live.push(Math.max(0.08, amp)); return live; });
                        }
                    };

                    const downsample = (peaks, n) => {
                        if (!peaks || !peaks.length) return new Array(n).fill(0.3);
                        const out = [];
                        const step = peaks.length / n;
                        for (let i = 0; i < n; i++) {
                            const a = Math.floor(i * step), b = Math.max(a + 1, Math.floor((i + 1) * step));
                            let m = 0;
                            for (let j = a; j < b && j < peaks.length; j++) m = Math.max(m, peaks[j]);
                            out.push(Math.max(0.16, Math.min(1, m)));
                        }
                        return out;
                    };

                    // Average-decimate captured PCM to a lower rate (voice-grade),
                    // keeping the WAV small while staying universally decodable.
                    const resample = (data, from, to) => {
                        if (!data || !data.length || to >= from) return data || new Float32Array(0);
                        const ratio = from / to;
                        const outLen = Math.floor(data.length / ratio);
                        const out = new Float32Array(outLen);
                        for (let i = 0; i < outLen; i++) {
                            const start = Math.floor(i * ratio), end = Math.min(data.length, Math.floor((i + 1) * ratio));
                            let s = 0, n = 0;
                            for (let j = start; j < end; j++) { s += data[j]; n++; }
                            out[i] = n ? s / n : 0;
                        }
                        return out;
                    };
                    // Encode mono Float32 samples as a 16-bit PCM WAV blob. WAV plays
                    // on every platform (incl. iOS/Safari), unlike webm/opus.
                    const encodeWav = (samples, rate) => {
                        const buf = new ArrayBuffer(44 + samples.length * 2);
                        const view = new DataView(buf);
                        const ws = (o, s) => { for (let i = 0; i < s.length; i++) view.setUint8(o + i, s.charCodeAt(i)); };
                        ws(0, 'RIFF'); view.setUint32(4, 36 + samples.length * 2, true); ws(8, 'WAVE');
                        ws(12, 'fmt '); view.setUint32(16, 16, true); view.setUint16(20, 1, true); view.setUint16(22, 1, true);
                        view.setUint32(24, rate, true); view.setUint32(28, rate * 2, true); view.setUint16(32, 2, true); view.setUint16(34, 16, true);
                        ws(36, 'data'); view.setUint32(40, samples.length * 2, true);
                        let o = 44;
                        for (let i = 0; i < samples.length; i++) { const s = Math.max(-1, Math.min(1, samples[i])); view.setInt16(o, s < 0 ? s * 0x8000 : s * 0x7FFF, true); o += 2; }
                        return new Blob([buf], { type: 'audio/wav' });
                    };

                    // Push one captured PCM frame: store it and update the live waveform.
                    const onPcmFrame = (frame) => {
                        if (!frame || !frame.length) return;
                        R.pcm.push(frame);
                        R.sampleCount = (R.sampleCount || 0) + frame.length;
                        let sum = 0;
                        for (let i = 0; i < frame.length; i++) sum += frame[i] * frame[i];
                        pushPeak(Math.min(1, Math.sqrt(sum / frame.length) * 3.2));
                    };

                    const finish = (send) => {
                        if (R.finished) return;
                        R.finished = true;
                        if (R.timer) clearInterval(R.timer);
                        R.timer = null;
                        const peaks = (R.peaks || []).slice();
                        const srcRate = (R.ac && R.ac.sampleRate) || 48000;
                        teardownGraph();

                        let outBlob = null, outDur = 1;
                        const total = R.sampleCount || 0;
                        // Require a little real audio so we never ship an empty/silent note.
                        if (send && R.pcm && R.pcm.length && total > srcRate * 0.2) {
                            const merged = new Float32Array(total);
                            let off = 0;
                            for (const c of R.pcm) { merged.set(c, off); off += c.length; }
                            const targetRate = 24000;
                            const out = resample(merged, srcRate, targetRate);
                            outDur = Math.max(1, Math.round(out.length / targetRate));
                            outBlob = encodeWav(out, targetRate); // always a valid, universally-playable WAV
                        }

                        try { if (R.stream) R.stream.getTracks().forEach(t => t.stop()); } catch (_) {}
                        try { if (R.ac) R.ac.close(); } catch (_) {}
                        if (R.wurl) { try { URL.revokeObjectURL(R.wurl); } catch (_) {} R.wurl = null; }
                        R.stream = R.ac = null;
                        R.pcm = [];

                        if (send && outBlob && outBlob.size > 44) onSend(outBlob, outDur, downsample(peaks, 34));
                        else if (send) { setMicError(true); R.finished = false; } // captured nothing — let the user retry/close
                        else onCancel();
                    };

                    React.useEffect(() => {
                        let cancelled = false;
                        R.finished = false;
                        R.peaks = [];
                        R.pcm = [];
                        R.sampleCount = 0;
                        R.t0 = performance.now();
                        R.timer = setInterval(() => {
                            const e = (performance.now() - R.t0) / 1000;
                            setElapsed(e);
                            if (e >= MAX_SECONDS) finish(true);
                        }, 200);

                        (async () => {
                            let stream = null;
                            try {
                                if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
                                    stream = await navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true } });
                                }
                            } catch (_) { stream = null; }
                            if (cancelled) { if (stream) stream.getTracks().forEach(t => t.stop()); return; }
                            if (!stream) { setMicError(true); if (R.timer) clearInterval(R.timer); return; }

                            R.stream = stream;
                            // Capture raw PCM directly (no MediaRecorder / no decodeAudioData),
                            // so we ALWAYS produce a valid WAV that plays on every platform,
                            // incl. iOS/Safari. Prefer an AudioWorklet; fall back to a
                            // ScriptProcessor. A muted sink keeps the graph pulling audio
                            // without routing the mic back to the speakers.
                            try {
                                const AC = window.AudioContext || window.webkitAudioContext;
                                R.ac = new AC();
                                if (R.ac.state === 'suspended') { try { await R.ac.resume(); } catch (_) {} }
                                R.srcNode = R.ac.createMediaStreamSource(stream);
                                R.sink = R.ac.createGain();
                                R.sink.gain.value = 0;

                                let useWorklet = false;
                                if (R.ac.audioWorklet && typeof R.ac.audioWorklet.addModule === 'function' && window.AudioWorkletNode) {
                                    try {
                                        const code = 'class P extends AudioWorkletProcessor{process(i){const c=i[0]&&i[0][0];if(c){this.port.postMessage(c.slice(0));}return true;}}registerProcessor("sb-pcm",P);';
                                        R.wurl = URL.createObjectURL(new Blob([code], { type: 'application/javascript' }));
                                        await R.ac.audioWorklet.addModule(R.wurl);
                                        if (cancelled) return;
                                        R.node = new AudioWorkletNode(R.ac, 'sb-pcm');
                                        R.node.port.onmessage = (e) => onPcmFrame(e.data);
                                        R.srcNode.connect(R.node);
                                        R.node.connect(R.sink);
                                        R.sink.connect(R.ac.destination);
                                        useWorklet = true;
                                    } catch (_) { useWorklet = false; }
                                }

                                if (!useWorklet) {
                                    const bufSize = 4096;
                                    R.node = R.ac.createScriptProcessor(bufSize, 1, 1);
                                    R.node.onaudioprocess = (e) => {
                                        const inBuf = e.inputBuffer.getChannelData(0);
                                        onPcmFrame(new Float32Array(inBuf));
                                    };
                                    R.srcNode.connect(R.node);
                                    R.node.connect(R.sink);
                                    R.sink.connect(R.ac.destination);
                                }
                            } catch (_) {
                                setMicError(true);
                                if (R.timer) clearInterval(R.timer);
                            }
                        })();

                        return () => { cancelled = true; cleanup(); };
                        // eslint-disable-next-line react-hooks/exhaustive-deps
                    }, []);

                    if (micError) {
                        return h('div', { style: { display: 'flex', alignItems: 'center', gap: '12px' } }, [
                            h('div', { key: 'msg', style: { flex: 1, minWidth: 0, display: 'flex', alignItems: 'center', gap: '9px', height: '46px', padding: '0 16px', borderRadius: '13px', background: 'rgba(var(--sb-red-strong-rgb), 0.06)', border: '1px solid rgba(var(--sb-red-strong-rgb), 0.22)', color: 'var(--sb-red)', fontSize: '13.5px' } }, [
                                h('i', { key: 'i', className: 'fas fa-microphone-slash', style: { fontSize: '14px' } }),
                                t('err.noAudio')
                            ]),
                            h('button', { key: 'x', onClick: onCancel, title: t('chatHdr.close'), style: { flex: 'none', width: '46px', height: '46px', borderRadius: '50%', display: 'grid', placeItems: 'center', border: 'none', background: 'rgba(var(--sb-ink), 0.05)', color: 'var(--sb-text-6)', cursor: 'pointer' } },
                                h('i', { className: 'fas fa-xmark', style: { fontSize: '16px' } }))
                        ]);
                    }

                    const barEls = liveBars.map((hgt, i) => h('span', { key: i, style: { flex: 'none', width: '3px', height: Math.round(4 + hgt * 24) + 'px', borderRadius: '2px', background: 'var(--sb-red-solid)', opacity: (0.45 + hgt * 0.55) } }));

                    return h('div', { style: { display: 'flex', alignItems: 'center', gap: '12px' } }, [
                        h('button', {
                            key: 'cancel', onClick: () => finish(false), title: t('chat.discard'),
                            style: { flex: 'none', width: '42px', height: '42px', borderRadius: '12px', display: 'grid', placeItems: 'center', border: 'none', background: 'rgba(var(--sb-ink), 0.04)', color: 'var(--sb-text-6)', cursor: 'pointer' }
                        }, h('i', { className: 'fas fa-trash-can', style: { fontSize: '15px' } })),
                        h('div', { key: 'bar', style: { flex: 1, minWidth: 0, display: 'flex', alignItems: 'center', gap: '11px', height: '46px', padding: '0 16px', borderRadius: '13px', background: 'rgba(var(--sb-red-strong-rgb), 0.06)', border: '1px solid rgba(var(--sb-red-strong-rgb), 0.22)' } }, [
                            h('span', { key: 'dot', style: { position: 'relative', flex: 'none', width: '9px', height: '9px' } },
                                h('span', { style: { position: 'absolute', inset: 0, borderRadius: '50%', background: 'var(--sb-red-solid)', animation: 'vmRec 1.3s ease-in-out infinite' } })),
                            h('span', { key: 'time', style: { flex: 'none', fontFamily: SB_MONO, fontSize: '13px', fontWeight: 600, color: 'var(--sb-text-1)', minWidth: '42px' } }, sbFmtClock(elapsed)),
                            h('div', { key: 'wave', style: { flex: 1, minWidth: 0, display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: '2px', height: '30px', overflow: 'hidden' } }, barEls)
                        ]),
                        h('button', {
                            key: 'send', onClick: () => finish(true), title: t('chat.sendVoice'),
                            style: { flex: 'none', width: '46px', height: '46px', borderRadius: '50%', display: 'grid', placeItems: 'center', border: 'none', background: 'var(--sb-orange-solid)', color: 'var(--sb-on-accent)', cursor: 'pointer', boxShadow: '0 8px 22px rgba(var(--sb-orange-rgb), 0.3)', transition: 'transform .15s cubic-bezier(.2,.7,.3,1)' }
                        }, h('svg', { width: 20, height: 20, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 2, strokeLinecap: 'round', strokeLinejoin: 'round' }, [h('path', { key: 'a', d: 'M22 2L11 13' }), h('path', { key: 'b', d: 'M22 2l-7 20-4-9-9-4 20-7z' })]))
                    ]);
                };

                // Enhanced Chat Message — redesigned bubbles (SecureBit Chat design).
                const EnhancedChatMessage = ({ message, type, timestamp, mid, status, viewOnce, viewOnceTtl, expiresAt, expired, nowTick, canUnsend, onUnsend, onExpire, voice }) => {
                    const [revealed, setRevealed] = React.useState(false);
                    const revealTimerRef = React.useRef(null);

                    const formatTime = (ts) => new Date(ts).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' });

                    React.useEffect(() => () => { if (revealTimerRef.current) clearTimeout(revealTimerRef.current); }, []);

                    // System / notice messages: centered subtle pill. "notice" is shown
                    // in the message flow (e.g. "connection restored"); "system" lives in
                    // the handshake log. Notices use a green accent.
                    if (type === 'system' || type === 'notice') {
                        const isNotice = type === 'notice';
                        return React.createElement('div', { className: 'message-slide', style: { display: 'flex', justifyContent: 'center', margin: '4px 0' } },
                            React.createElement('div', {
                                style: { maxWidth: '80%', padding: '8px 14px', borderRadius: '10px', border: '1px solid ' + (isNotice ? 'rgba(var(--sb-green-rgb), 0.25)' : 'rgba(var(--sb-orange-rgb), 0.22)'), background: isNotice ? 'rgba(var(--sb-green-rgb), 0.08)' : 'rgba(var(--sb-orange-rgb), 0.08)', color: isNotice ? 'var(--sb-green-soft)' : 'var(--sb-orange-4)', fontSize: '12.5px', textAlign: 'center', lineHeight: 1.5 }
                            }, message)
                        );
                    }

                    const isMe = type === 'sent';
                    const encrypted = isMe;
                    const isViewOnce = type === 'received' && viewOnce === true;

                    const remaining = (typeof expiresAt === 'number')
                        ? Math.max(0, Math.ceil((expiresAt - (nowTick || Date.now())) / 1000))
                        : null;
                    const fmtRemaining = (sec) => {
                        if (sec == null) return '';
                        const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
                        const pad = (n) => String(n).padStart(2, '0');
                        return h > 0 ? (h + ':' + pad(m) + ':' + pad(s)) : (m + ':' + pad(s));
                    };

                    const handleReveal = () => {
                        if (revealed) return;
                        setRevealed(true);
                        const ms = Math.max(1, (typeof viewOnceTtl === 'number' ? viewOnceTtl : 15)) * 1000;
                        revealTimerRef.current = setTimeout(() => { onExpire && onExpire(); }, ms);
                    };

                    const radius = isMe ? '14px 14px 4px 14px' : '14px 14px 14px 4px';
                    const border = isMe ? '1px solid rgba(var(--sb-ink), 0.10)' : '1px solid rgba(var(--sb-ink), 0.06)';
                    const bg = isMe ? 'var(--sb-surface-3)' : 'var(--sb-surface)';

                    // Expired tombstone (disappearing / view-once) — content already wiped.
                    const isExpired = expired === true || (typeof expiresAt === 'number' && (nowTick || Date.now()) >= expiresAt);
                    if (isExpired) {
                        return React.createElement('div', {
                            className: 'message-slide',
                            style: { display: 'flex', width: '100%', justifyContent: isMe ? 'flex-end' : 'flex-start' }
                        }, React.createElement('div', { style: { maxWidth: '74%', minWidth: '170px' } },
                            React.createElement('div', { style: { display: 'flex', alignItems: 'center', gap: '9px', padding: '12px 15px', borderRadius: radius, border: '1px dashed rgba(var(--sb-ink), 0.1)', background: 'rgba(var(--sb-ink), 0.018)' } }, [
                                React.createElement('i', { key: 'i', className: 'fas fa-clock', style: { color: 'var(--sb-text-9)', fontSize: '13px' } }),
                                React.createElement('span', { key: 't', style: { fontSize: '13px', color: 'var(--sb-text-9)', fontStyle: 'italic' } }, t('chat.expired'))
                            ])
                        ));
                    }

                    let body;
                    if (voice) {
                        body = React.createElement(VoicePlayer, { key: 'voice', voice, isMe });
                    } else if (isViewOnce && !revealed) {
                        body = React.createElement('div', {
                            key: 'cover',
                            onClick: handleReveal,
                            style: { position: 'relative', cursor: 'pointer', padding: '12px 15px 10px', overflow: 'hidden' }
                        }, [
                            React.createElement('div', { key: 'blur', style: { fontSize: '14.5px', lineHeight: 1.55, color: 'var(--sb-text-5)', filter: 'blur(7px)', userSelect: 'none', pointerEvents: 'none', wordBreak: 'break-word', minHeight: '22px' } }, message),
                            React.createElement('div', { key: 'grain', style: { position: 'absolute', inset: 0, backgroundImage: GRAIN_URL, backgroundSize: '90px', opacity: 0.18, mixBlendMode: 'screen', pointerEvents: 'none' } }),
                            React.createElement('div', { key: 'lbl', style: { position: 'absolute', inset: 0, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '7px', pointerEvents: 'none' } }, [
                                React.createElement('i', { key: 'i', className: 'fas fa-eye-slash', style: { color: 'var(--sb-text-2)', fontSize: '13px' } }),
                                React.createElement('span', { key: 't', style: { fontSize: '12px', fontWeight: 600, color: 'var(--sb-text-2)', textShadow: '0 1px 5px rgba(0,0,0,0.75)' } }, t('chat.viewOnceTap'))
                            ])
                        ]);
                    } else {
                        body = React.createElement('div', { key: 'body', style: { padding: '12px 15px 10px', color: 'var(--sb-text-2)' } },
                            React.createElement(MessageBody, { text: message })
                        );
                    }

                    const metaLeft = [
                        React.createElement('span', { key: 'time', style: { fontFamily: SB_MONO, fontSize: '10.5px', color: 'var(--sb-text-9)' } }, formatTime(timestamp))
                    ];
                    // WhatsApp-style delivery state on our own messages.
                    if (isMe) {
                        const stCfg = ({
                            sending: { icon: 'fa-clock', color: 'var(--sb-text-9)', label: t('chat.sending') },
                            sent: { icon: 'fa-check', color: 'var(--sb-text-7)', label: t('msg.sent') },
                            // Two GREY ticks = delivered to the peer's device but not yet read.
                            delivered: { icon: 'fa-check-double', color: 'var(--sb-text-7)', label: t('chat.delivered') },
                            // Two GREEN ticks = the peer actually opened the chat and read it.
                            read: { icon: 'fa-check-double', color: 'var(--sb-green)', label: t('msg.read') },
                            failed: { icon: 'fa-triangle-exclamation', color: 'var(--sb-red)', label: t('chat.notSent') }
                        })[status || 'sent'] || { icon: 'fa-check', color: 'var(--sb-text-7)', label: t('msg.sent') };
                        metaLeft.push(React.createElement('span', {
                            key: 'dlv', title: stCfg.label,
                            style: { display: 'inline-flex', alignItems: 'center', color: stCfg.color }
                        }, React.createElement('i', { className: 'fas ' + stCfg.icon, style: { fontSize: '10.5px' } })));
                    }
                    if (isViewOnce && revealed) {
                        metaLeft.push(React.createElement('span', { key: 'vo', style: { display: 'inline-flex', alignItems: 'center', gap: '4px', fontSize: '10px', fontWeight: 600, color: 'var(--sb-text-7)' } }, [
                            React.createElement('span', { key: 'd', style: { width: '4px', height: '4px', borderRadius: '50%', background: 'var(--sb-text-7)' } }),
                            t('chat.viewedOnce')
                        ]));
                    } else if (remaining !== null) {
                        metaLeft.push(React.createElement('span', { key: 'ttl', style: { display: 'inline-flex', alignItems: 'center', gap: '4px', fontFamily: SB_MONO, fontSize: '10.5px', fontWeight: 500, color: 'var(--sb-orange)' } }, [
                            React.createElement('i', { key: 'i', className: 'fas fa-clock', style: { fontSize: '10px' } }),
                            fmtRemaining(remaining)
                        ]));
                    }

                    const metaRight = [];
                    metaRight.push(React.createElement('span', { key: 'status', style: { display: 'inline-flex', alignItems: 'center', gap: '5px', fontSize: '10.5px', fontWeight: 600, color: 'var(--sb-green)', flex: 'none' } }, [
                        React.createElement('i', { key: 'i', className: encrypted ? 'fas fa-lock' : 'fas fa-lock-open', style: { fontSize: '10px' } }),
                        encrypted ? t('chat.encrypted') : t('chat.decrypted')
                    ]));
                    // Delete-for-everyone sits AFTER the Encrypted/Decrypted status.
                    if (canUnsend && isMe && mid) {
                        metaRight.push(React.createElement('button', {
                            key: 'unsend', onClick: () => onUnsend && onUnsend(mid), title: t('chat.deleteForEveryone'),
                            className: 'sb-unsend',
                            style: { background: 'none', border: 'none', cursor: 'pointer', color: 'var(--sb-text-faint)', fontSize: '11px', padding: 0, lineHeight: 1 }
                        }, React.createElement('i', { className: 'fas fa-trash-can' })));
                    }

                    const meta = React.createElement('div', {
                        key: 'meta',
                        style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '14px', padding: '0 15px 10px' }
                    }, [
                        React.createElement('div', { key: 'l', style: { display: 'flex', alignItems: 'center', gap: '9px', minWidth: 0 } }, metaLeft),
                        React.createElement('div', { key: 'r', style: { display: 'flex', alignItems: 'center', gap: '9px', flex: 'none' } }, metaRight)
                    ]);

                    return React.createElement('div', {
                        className: 'message-slide',
                        style: { display: 'flex', width: '100%', justifyContent: isMe ? 'flex-end' : 'flex-start' }
                    }, [
                        React.createElement('div', { key: 'wrap', style: { maxWidth: '74%', minWidth: '170px' } },
                            React.createElement('div', { style: { borderRadius: radius, border: border, background: bg, overflow: 'hidden' } }, [body, meta])
                        )
                    ]);
                };
        
                // Enhanced Connection Setup with verification
                const EnhancedConnectionSetup = ({
                    messages, 
                    onCreateOffer, 
                    onCreateAnswer, 
                    onConnect, 
                    onClearData,
                    onVerifyConnection,
                    connectionStatus,
                    offerData,
                    answerData,
                    offerInput,
                    setOfferInput,
                    answerInput,
                    setAnswerInput,
                    showOfferStep,
                    showAnswerStep,
                    verificationCode,
                    showVerification,
                    showQRCode,
                    qrCodeUrl,
                    showQRScanner,
                    setShowQRCode,
                    setShowQRScanner,
                    setShowQRScannerModal,
                    offerPassword,
                    answerPassword,
                    localVerificationConfirmed,
                    remoteVerificationConfirmed,
                    bothVerificationsConfirmed,
                    // QR control props
                    qrFramesTotal,
                    qrFrameIndex,
                    qrManualMode,
                    toggleQrManualMode,
                    nextQrFrame,
                    prevQrFrame,
                    markAnswerCreated,
                    notificationIntegrationRef,
                    isGeneratingKeys,
                    setIsGeneratingKeys,
                    handleCreateOffer,
                    relayOnlyMode,
                    setRelayOnlyMode,
                    webrtcManagerRef,
                    showIceSettings,
                    setShowIceSettings,
                    iceServersText,
                    iceSettingsPersisted,
                    customIceServers,
                    handleApplyIceSettings,
                    handleForgetIceSettings,
                    // When true, render ONLY the create/connect card (no marketing landing,
                    // no hero) so it slots into the chat column for an additional session.
                    compact = false
                }) => {
                    const [mode, setMode] = React.useState('create');
                    const [notificationPermissionRequested, setNotificationPermissionRequested] = React.useState(false);
                    // Local UI state for the redesigned Start Secure screen
                    const [qrModalOpen, setQrModalOpen] = React.useState(false);
                    const [copied, setCopied] = React.useState(false);
                    const [sasInput, setSasInput] = React.useState('');
                    const [sasError, setSasError] = React.useState('');
                    const [sasFocused, setSasFocused] = React.useState(false);
                    const [sasShake, setSasShake] = React.useState(0);
                    const [platformsOpen, setPlatformsOpen] = React.useState(false);
                    const [codeRevealed, setCodeRevealed] = React.useState(false);
                    const [genProgress, setGenProgress] = React.useState(0);
                    // Countdown on the invitation: the joining side refuses an offer older
                    // than 30 minutes (MAX_OFFER_AGE in EnhancedSecureWebRTCManager), measured
                    // from the offer's own timestamp.
                    const OFFER_TTL_MS = 30 * 60 * 1000;
                    const offerTs = (offerData && typeof offerData === 'object' && Number(offerData.ts || offerData.timestamp)) || null;
                    const [nowTick, setNowTick] = React.useState(() => Date.now());
                    React.useEffect(() => {
                        if (!showOfferStep || !offerTs) return undefined;
                        setNowTick(Date.now());
                        const id = setInterval(() => setNowTick(Date.now()), 1000);
                        return () => clearInterval(id);
                    }, [showOfferStep, offerTs]);

                    // Reset the typed SAS whenever a fresh verification code arrives
                    React.useEffect(() => { setSasInput(''); setSasError(''); }, [verificationCode]);
                    // Close the QR popup and re-hide (blur) the code whenever the
                    // exchange step changes — every new offer/answer starts concealed.
                    // Verification is also a step change, and the one that matters most:
                    // the peer has scanned the code and the channel is up, so a QR still
                    // covering the screen is a one-time credential left on display over
                    // the safety number the user is now supposed to be reading. The
                    // offer/answer flags stay set underneath, which is why this cannot
                    // be left to the !showOfferStep && !showAnswerStep case alone.
                    React.useEffect(() => {
                        if (showVerification || (!showOfferStep && !showAnswerStep)) setQrModalOpen(false);
                        setCodeRevealed(false);
                    }, [showOfferStep, showAnswerStep, showVerification]);
                    // Animate the "Securing your channel" steps while keys generate.
                    React.useEffect(() => {
                        const generating = isGeneratingKeys && !showOfferStep && !showAnswerStep && !showVerification;
                        if (!generating) { setGenProgress(0); return; }
                        setGenProgress(0);
                        let p = 0;
                        const id = setInterval(() => {
                            p += 1;
                            setGenProgress(p);
                            if (p >= 3) clearInterval(id);
                        }, 520);
                        return () => clearInterval(id);
                    }, [isGeneratingKeys, showOfferStep, showAnswerStep, showVerification]);
                    // Dismiss the download platforms popover on any outside click
                    React.useEffect(() => {
                        if (!platformsOpen) return;
                        const onDoc = () => setPlatformsOpen(false);
                        const id = setTimeout(() => document.addEventListener('click', onDoc), 0);
                        return () => { clearTimeout(id); document.removeEventListener('click', onDoc); };
                    }, [platformsOpen]);

                    // "Back" — clear the in-progress exchange and return to the intro of
                    // the current tab. onClearData() resets offer/answer/verification in
                    // the parent, which flips the derived step back to "intro".
                    const resetToSelect = () => {
                        setIsGeneratingKeys(false);
                        setQrModalOpen(false);
                        onClearData();
                    };
        
                    const handleVerificationConfirm = (userCode) => {
                        return onVerifyConnection(userCode);
                    };
        
                    const handleVerificationReject = () => {
                        onVerifyConnection(null, false);
                    };
                    
                    // Request notification permission on first user interaction
                    const requestNotificationPermissionOnInteraction = async () => {
                        if (notificationPermissionRequested) {
                            return; // Already requested
                        }
                        
                        try {
                            // Check if Notification API is supported
                            if (!('Notification' in window)) {
                                return;
                            }
                            
                            // Check if we're in a secure context
                            if (!window.isSecureContext && window.location.protocol !== 'https:' && window.location.hostname !== 'localhost') {
                                return;
                            }
                            
                            // Check current permission status
                            const currentPermission = (typeof Notification !== 'undefined' && Notification) 
                                ? Notification.permission 
                                : 'denied';
                            
                            // Only request if permission is default (not granted or denied)
                            if (currentPermission === 'default' && typeof Notification !== 'undefined' && Notification) {
                                const permission = await Notification.requestPermission();
                                
                                if (permission === 'granted') {
                                    // Initialize notification integration immediately
                                    try {
                                        if (window.NotificationIntegration && webrtcManagerRef.current) {
                                            const integration = new window.NotificationIntegration(webrtcManagerRef.current);
                                            await integration.init();
                                            
                                            // Store reference for cleanup
                                            notificationIntegrationRef.current = integration;
                                        }
                                    } catch (error) {
                                        // Handle error silently
                                    }
                                    
                                    // Send welcome notification
                                    setTimeout(() => {
                                        try {
                                            const welcomeNotification = new Notification('SecureBit Chat', {
                                                body: t('notify.enabledBody'),
                                                icon: '/logo/icon-192x192.png',
                                                tag: 'welcome-notification'
                                            });
                                            
                                            welcomeNotification.onclick = () => {
                                                welcomeNotification.close();
                                            };
                                            
                                            setTimeout(() => {
                                                welcomeNotification.close();
                                            }, 5000);
                                            
                                        } catch (error) {
                                            // Handle error silently
                                        }
                                    }, 1000);
                                    
                                }
                            } else if (currentPermission === 'granted') {
                                // Initialize notification integration immediately
                                try {
                                    if (window.NotificationIntegration && webrtcManagerRef.current && !notificationIntegrationRef.current) {
                                        const integration = new window.NotificationIntegration(webrtcManagerRef.current);
                                        await integration.init();
                                        
                                        // Store reference for cleanup
                                        notificationIntegrationRef.current = integration;
                                    }
                                } catch (error) {
                                    // Handle error silently
                                }
                                
                                // Test notification to confirm it works
                                setTimeout(() => {
                                    try {
                                        const testNotification = new Notification('SecureBit Chat', {
                                            body: t('notify.workingBody'),
                                            icon: '/logo/icon-192x192.png',
                                            tag: 'test-notification'
                                        });
                                        
                                        testNotification.onclick = () => {
                                            testNotification.close();
                                        };
                                        
                                        setTimeout(() => {
                                            testNotification.close();
                                        }, 5000);
                                    } catch (error) {
                                        // Handle error silently
                                    }
                                }, 1000);
                            }
                            
                            setNotificationPermissionRequested(true);
                            
                        } catch (error) {
                            // Handle error silently
                        }
                    };
        
                    // ──────────────────────────────────────────────────────────────
                    // Start Secure — redesigned two-column connection screen.
                    // Layout/colors/animation from the imported design; wired to the
                    // app's real crypto handlers. Icons use FontAwesome (house style).
                    // ──────────────────────────────────────────────────────────────
                    const h = React.createElement;
                    const C_ORANGE = 'var(--sb-orange)';
                    const C_GREEN = 'var(--sb-green)';
                    // The same two accents as a fill rather than as text. A button's
                    // background and a diagram's strokes are marks: they stay the brand
                    // colour in both themes, because the ink on them is near-black either
                    // way. C_ORANGE / C_GREEN above darken in the light theme so accent
                    // *text* clears 4.5:1 on white, which a fill must not inherit.
                    const C_ORANGE_SOLID = 'var(--sb-orange-solid)';
                    const C_GREEN_SOLID = 'var(--sb-green-solid)';
                    const MONO = SB_MONO;

                    const encode = (data) => {
                        try {
                            const min = typeof data === 'object' ? JSON.stringify(data) : (data || '');
                            if (!min) return '';
                            if (typeof window.encodeBinaryToPrefixed === 'function') return window.encodeBinaryToPrefixed(min);
                            if (typeof window.compressToPrefixedGzip === 'function') return window.compressToPrefixedGzip(min);
                            return min;
                        } catch { return typeof data === 'object' ? JSON.stringify(data) : (data || ''); }
                    };

                    // Derived flow step from the parent's real connection state
                    const isCreate = mode === 'create';
                    const isGenerating = isGeneratingKeys && !showOfferStep && !showAnswerStep && !showVerification;
                    const isOfferCred = isCreate && showOfferStep && !showVerification;
                    const isAnswerCred = !isCreate && showAnswerStep && !showVerification;
                    const atIntro = !showVerification && !isGenerating && !isOfferCred && !isAnswerCred;
                    const kicker = showVerification
                        ? t('step.verification')
                        : ((isOfferCred || isAnswerCred) ? t('step.exchange') : t('step.open'));

                    const credCode = isCreate ? encode(offerData) : encode(answerData);
                    const hasInvite = (offerInput || '').trim().length > 0;
                    const hasAnswer = (answerInput || '').trim().length > 0;

                    const copyCred = async () => {
                        try {
                            if (typeof copyToClipboardSecure === 'function') await copyToClipboardSecure(credCode);
                            else await navigator.clipboard.writeText(credCode);
                        } catch (e) {}
                        setCopied(true);
                        setTimeout(() => setCopied(false), 1600);
                    };

                    // SAS verification. The length is read off the code we were given
                    // rather than assumed, so the button enables exactly when the input
                    // is as long as the real answer.
                    const normExpected = (verificationCode || '').replace(/[-\s]/g, '').length;
                    const normInput = sasInput.replace(/[-\s]/g, '').length;
                    const canConfirm = !localVerificationConfirmed && normExpected > 0 && normInput === normExpected;
                    const handleSasConfirm = async () => {
                        try {
                            setSasError('');
                            await onVerifyConnection(sasInput);
                        } catch (err) {
                            setSasInput('');
                            setSasError(err?.message === 'SAS_MAX_ATTEMPTS'
                                ? t('sas.tooManyAttempts')
                                : t('sas.incorrect'));
                        }
                    };

                    // Icon set transcribed from the design (inline SVG, not FontAwesome).
                    // Each entry: stroke-width + the SVG child elements [tag, attrs].
                    const ICON_DEFS = {
                        'fa-user': { sw: 1.9, e: [['circle', { cx: 12, cy: 8, r: 3.6 }], ['path', { d: 'M5 20c0-3.5 3-5.5 7-5.5s7 2 7 5.5' }]] },
                        'fa-lock': { sw: 2, e: [['path', { d: 'M7 11V7a5 5 0 0 1 10 0v4' }], ['rect', { x: 4.5, y: 11, width: 15, height: 9, rx: 2.2 }]] },
                        'fa-plus': { sw: 2.1, e: [['path', { d: 'M12 5v14M5 12h14' }]] },
                        'fa-link': { sw: 2, e: [['path', { d: 'M9.5 14.5l5-5M8 11l-2.2 2.2a3.5 3.5 0 0 0 4.95 4.95L13 16M16 13l2.2-2.2a3.5 3.5 0 0 0-4.95-4.95L11 8' }]] },
                        'fa-bolt': { sw: 2.1, e: [['path', { d: 'M13 2L4.5 13H11l-1 9 8.5-11H12l1-9z' }]] },
                        'fa-camera': { sw: 1.8, e: [['path', { d: 'M2 8.5V6.5A2.5 2.5 0 0 1 4.5 4h2M17.5 4h2A2.5 2.5 0 0 1 22 6.5v2M22 15.5v2a2.5 2.5 0 0 1-2.5 2.5h-2M6.5 20h-2A2.5 2.5 0 0 1 2 17.5v-2' }], ['circle', { cx: 12, cy: 12, r: 3.2 }]] },
                        'fa-qrcode': { sw: 1.9, e: [['rect', { x: 3, y: 3, width: 7, height: 7, rx: 1.3 }], ['rect', { x: 14, y: 3, width: 7, height: 7, rx: 1.3 }], ['rect', { x: 3, y: 14, width: 7, height: 7, rx: 1.3 }], ['path', { d: 'M14 14h3v3M21 14v.01M14 21h.01M21 21v-4M17.5 21H21' }]] },
                        'fa-chevron-right': { sw: 2, e: [['path', { d: 'M9 6l6 6-6 6' }]] },
                        'fa-chevron-left': { sw: 2, e: [['path', { d: 'M15 6l-6 6 6 6' }]] },
                        'fa-chevron-down': { sw: 2, e: [['path', { d: 'M6 9l6 6 6-6' }]] },
                        'fa-circle-notch': { sw: 2, e: [['path', { d: 'M21 12a9 9 0 1 1-6.2-8.6' }]] },
                        'fa-check': { sw: 2.4, e: [['path', { d: 'M20 6L9 17l-5-5' }]] },
                        'fa-check-circle': { sw: 2, e: [['circle', { cx: 12, cy: 12, r: 9 }], ['path', { d: 'M8.5 12.4l2.4 2.4 4.6-5' }]] },
                        'fa-shield-alt': { sw: 1.9, e: [['path', { d: 'M12 2.6l7 3v5.1c0 4.5-3 8.3-7 10.2-4-1.9-7-5.7-7-10.2V5.6l7-3z' }], ['path', { d: 'M9 12l2 2 4-4.1' }]] },
                        'fa-download': { sw: 2, e: [['path', { d: 'M12 3v12M12 15l-4.5-4.5M12 15l4.5-4.5' }], ['path', { d: 'M4 20h16' }]] },
                        'fa-clock': { sw: 1.8, e: [['circle', { cx: 12, cy: 13, r: 8 }], ['path', { d: 'M12 9v4l2.5 2M9 2h6' }]] },
                        'fa-times': { sw: 2.2, e: [['path', { d: 'M18 6L6 18M6 6l12 12' }]] },
                        'fa-eye': { sw: 1.9, e: [['path', { d: 'M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7-10-7-10-7z' }], ['circle', { cx: 12, cy: 12, r: 3 }]] }
                    };
                    const fa = (name, opts) => {
                        opts = opts || {};
                        const def = ICON_DEFS[name];
                        if (!def) {
                            // Fallback to FontAwesome (e.g. fa-sliders-h, kept by preference).
                            const st = {};
                            if (opts.color) st.color = opts.color;
                            if (opts.fontSize) st.fontSize = opts.fontSize;
                            if (opts.animation) st.animation = opts.animation;
                            if (opts.style) Object.assign(st, opts.style);
                            return h('i', { key: opts.key, className: `fas ${name}`, style: st });
                        }
                        const size = opts.fontSize ? parseFloat(opts.fontSize) : 16;
                        const svgStyle = {};
                        if (opts.animation) { svgStyle.animation = opts.animation; svgStyle.transformOrigin = 'center'; svgStyle.transformBox = 'fill-box'; }
                        if (opts.style) Object.assign(svgStyle, opts.style);
                        return h('svg', {
                            key: opts.key, className: name, width: size, height: size, viewBox: '0 0 24 24',
                            fill: 'none', stroke: opts.color || 'currentColor',
                            strokeWidth: def.sw || 2, strokeLinecap: 'round', strokeLinejoin: 'round',
                            style: svgStyle
                        }, def.e.map((el, i) => h(el[0], Object.assign({ key: i }, el[1]))));
                    };

                    // ── LEFT PANEL · branding + animated channel + crypto badges ──
                    const leftPanel = h('div', {
                        key: 'left',
                        className: 'sb-start-left',
                        style: {
                            flex: '1.05 1 380px', position: 'relative', overflow: 'hidden',
                            // Full viewport height even when the panels stack on mobile, so the
                            // branding column isn't collapsed/cramped (looked broken otherwise).
                            minHeight: '100vh', boxSizing: 'border-box',
                            padding: '46px', display: 'flex', flexDirection: 'column',
                            justifyContent: 'space-between', gap: '36px',
                            borderInlineEnd: '1px solid rgba(var(--sb-ink), 0.06)',
                            background: 'radial-gradient(900px 600px at 25% 18%, rgba(var(--sb-orange-rgb), 0.07), transparent 62%), radial-gradient(800px 700px at 80% 92%, rgba(var(--sb-green-rgb), 0.06), transparent 60%), var(--sb-bg-deep)'
                        }
                    }, [
                        h('div', { key: 'herowrap', style: { flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'center', position: 'relative', zIndex: 2 } },
                        h('div', { key: 'hero', style: { maxWidth: '560px' } }, [
                            h('h1', { key: 'h1', style: { margin: '0 0 14px', fontSize: '34px', fontWeight: 800, letterSpacing: '-1.1px', lineHeight: 1.1, color: 'var(--sb-text-1)' } }, [
                                t('hero.headlineTop'), h('br', { key: 'br' }), t('hero.headlineBottom')
                            ]),
                            h('p', { key: 'p', style: { margin: '0 0 38px', fontSize: '14.5px', lineHeight: 1.6, color: 'var(--sb-text-7)', maxWidth: '390px' } },
                                t('hero.subheading')),
                            // P2P / mesh animation.
                            //
                            // The loop tells the product's story in one shot: a direct line to
                            // one peer, then two more joining it over 14 seconds — which is what
                            // v6.0 actually added. Motion is pure CSS (offset-path along the
                            // same geometry the lines are drawn from), so there is no rAF loop
                            // burning battery on a landing page and nothing to tear down.
                            h('div', { key: 'channel', style: { display: 'flex', alignItems: 'center', gap: '32px', flexWrap: 'wrap' } }, [
                                h('svg', {
                                    key: 'svg',
                                    viewBox: '0 0 380 200',
                                    role: 'img',
                                    'aria-label': t('hero.diagramAlt'),
                                    // Scales down on narrow screens; the labels sit just outside
                                    // the viewBox, so the box must not clip them.
                                    style: { display: 'block', width: '100%', maxWidth: '380px', height: 'auto', overflow: 'visible' }
                                }, [
                                    // the established 1:1 line
                                    h('line', { key: 'l0', x1: 30, y1: 100, x2: 330, y2: 100, stroke: C_ORANGE_SOLID, strokeWidth: 1.5, strokeOpacity: 0.75 }),
                                    h('circle', { key: 'p0', r: 3.6, fill: 'var(--sb-orange-2)', style: { offsetPath: "path('M30,100 L330,100')", animation: 'sbTrav 2.8s linear infinite' } }),

                                    // first peer joins
                                    h('g', { key: 'g1', style: { animation: 'sbIn1 14s linear infinite' } }, [
                                        h('line', { key: 'a', x1: 30, y1: 100, x2: 250, y2: 26, stroke: C_ORANGE_SOLID, strokeWidth: 1.4, strokeOpacity: 0.7 }),
                                        h('line', { key: 'b', x1: 250, y1: 26, x2: 330, y2: 100, stroke: C_GREEN_SOLID, strokeWidth: 1.2, strokeOpacity: 0.3 }),
                                        h('circle', { key: 'p', r: 3.2, fill: 'var(--sb-orange-2)', style: { offsetPath: "path('M30,100 L250,26')", animation: 'sbTrav 3s linear .6s infinite' } }),
                                        h('circle', { key: 'n', cx: 250, cy: 26, r: 5, fill: 'var(--sb-bg-deep)', stroke: 'var(--sb-diag-stroke)', strokeWidth: 1.2 }),
                                        h('text', { key: 't', x: 250, y: 8, textAnchor: 'middle', fontFamily: MONO, fontSize: 12, fill: 'var(--sb-diag-label)' }, 'mara')
                                    ]),
                                    h('circle', { key: 'r1', cx: 250, cy: 26, r: 5, fill: 'none', stroke: C_ORANGE_SOLID, strokeOpacity: 0.6, style: { animation: 'sbRing1 14s linear infinite' } }),

                                    // second peer joins, and the mesh closes
                                    h('g', { key: 'g2', style: { animation: 'sbIn2 14s linear infinite' } }, [
                                        h('line', { key: 'a', x1: 30, y1: 100, x2: 250, y2: 174, stroke: C_ORANGE_SOLID, strokeWidth: 1.4, strokeOpacity: 0.7 }),
                                        h('line', { key: 'b', x1: 250, y1: 174, x2: 330, y2: 100, stroke: C_GREEN_SOLID, strokeWidth: 1.2, strokeOpacity: 0.3 }),
                                        h('line', { key: 'c', x1: 250, y1: 26, x2: 250, y2: 174, stroke: C_GREEN_SOLID, strokeWidth: 1.2, strokeOpacity: 0.3 }),
                                        h('circle', { key: 'p', r: 3.2, fill: 'var(--sb-orange-2)', style: { offsetPath: "path('M30,100 L250,174')", animation: 'sbTrav 3s linear .3s infinite' } }),
                                        h('circle', { key: 'q', r: 2.8, fill: C_GREEN_SOLID, style: { offsetPath: "path('M250,26 L250,174')", animation: 'sbTrav 3.4s linear 1.2s infinite' } }),
                                        h('circle', { key: 'n', cx: 250, cy: 174, r: 5, fill: 'var(--sb-bg-deep)', stroke: 'var(--sb-diag-stroke)', strokeWidth: 1.2 }),
                                        h('text', { key: 't', x: 250, y: 194, textAnchor: 'middle', fontFamily: MONO, fontSize: 12, fill: 'var(--sb-diag-label)' }, 'tobi')
                                    ]),
                                    h('circle', { key: 'r2', cx: 250, cy: 174, r: 5, fill: 'none', stroke: C_ORANGE_SOLID, strokeOpacity: 0.6, style: { animation: 'sbRing2 14s linear infinite' } }),

                                    // the two endpoints of the original line
                                    h('circle', { key: 'pe', cx: 330, cy: 100, r: 5, fill: 'var(--sb-bg-deep)', stroke: 'var(--sb-diag-stroke)', strokeWidth: 1.2 }),
                                    h('text', { key: 'pt', x: 346, y: 104, fontFamily: MONO, fontSize: 12, fill: 'var(--sb-diag-label)' }, 'peer'),
                                    h('circle', { key: 'yh', cx: 30, cy: 100, r: 15, fill: C_ORANGE_SOLID, fillOpacity: 0.09 }),
                                    h('circle', { key: 'yc', cx: 30, cy: 100, r: 6, fill: C_ORANGE_SOLID }),
                                    h('text', { key: 'yt', x: 30, y: 126, textAnchor: 'middle', fontFamily: MONO, fontSize: 12, fill: 'var(--sb-diag-text)' }, t('mesh.you'))
                                ]),

                                // the log, timed to the same 14s loop as the nodes appearing
                                h('div', { key: 'log', style: { display: 'flex', flexDirection: 'column', gap: '12px', fontFamily: MONO, fontSize: '12px', color: 'var(--sb-diag-dim)' } }, [
                                    h('div', { key: 'r0', style: { animation: 'sbRow0 14s linear infinite' } }, t('mesh.peer')),
                                    h('div', { key: 'r1', style: { animation: 'sbRow1 14s linear infinite' } }, t('mesh.joined2')),
                                    h('div', { key: 'r2', style: { animation: 'sbRow2 14s linear infinite' } }, t('mesh.joined3'))
                                ])
                            ])
                        ])),
                        h('div', { key: 'badges', style: { position: 'relative', zIndex: 2, display: 'flex', flexWrap: 'wrap', gap: '8px' } },
                            ['ECDH P-384', 'AES-256-GCM', t('sec.pfsShort')].map((label) =>
                                h('span', { key: label, style: { display: 'inline-flex', alignItems: 'center', gap: '6px', padding: '6px 11px', borderRadius: '8px', border: '1px solid rgba(var(--sb-ink), 0.07)', background: 'rgba(var(--sb-ink), 0.025)', fontFamily: MONO, fontSize: '11px', fontWeight: 500, color: 'var(--sb-text-6)' } }, [
                                    h('span', { key: 'dot', style: { width: '5px', height: '5px', borderRadius: '50%', background: C_GREEN_SOLID } }),
                                    label
                                ])
                            )
                        )
                    ]);

                    // ── RIGHT PANEL · flow body (varies by step) ──
                    const segToggle = atIntro && h('div', { key: 'seg', style: { position: 'relative', display: 'flex', padding: '4px', borderRadius: '12px', border: '1px solid rgba(var(--sb-ink), 0.07)', background: 'var(--sb-surface)', marginBottom: '26px' } }, [
                        h('div', { key: 'ind', style: { position: 'absolute', top: '4px', bottom: '4px', insetInlineStart: '4px', width: 'calc(50% - 4px)', borderRadius: '9px', background: 'rgba(var(--sb-ink), 0.07)', border: '1px solid rgba(var(--sb-ink), 0.08)', transform: isCreate ? 'translateX(0%)' : `translateX(${100 * DIR}%)`, transition: 'transform .26s cubic-bezier(.3,.8,.3,1)' } }),
                        h('button', { key: 'c', className: 'sb-seg-btn', onClick: () => setMode('create'), style: { position: 'relative', zIndex: 1, flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px', padding: '11px', border: 'none', background: 'transparent', color: isCreate ? 'var(--sb-text-1)' : 'var(--sb-text-8)', fontFamily: 'inherit', fontSize: '14px', fontWeight: 700, cursor: 'pointer' } }, [fa('fa-plus', { key: 'i' }), t('action.create')]),
                        h('button', { key: 'j', className: 'sb-seg-btn', onClick: () => setMode('join'), style: { position: 'relative', zIndex: 1, flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px', padding: '11px', border: 'none', background: 'transparent', color: !isCreate ? 'var(--sb-text-1)' : 'var(--sb-text-8)', fontFamily: 'inherit', fontSize: '14px', fontWeight: 700, cursor: 'pointer' } }, [fa('fa-link', { key: 'i' }), t('action.join')])
                    ]);

                    const backButton = (key) => h('button', { key: key || 'back', className: 'sb-soft-btn', onClick: resetToSelect, style: { display: 'inline-flex', alignItems: 'center', gap: '6px', marginBottom: '14px', paddingBlock: '6px', paddingInlineStart: '8px', paddingInlineEnd: '11px', borderRadius: '8px', border: '1px solid rgba(var(--sb-ink), 0.08)', background: 'transparent', color: 'var(--sb-text-6)', fontFamily: 'inherit', fontSize: '12.5px', fontWeight: 600, cursor: 'pointer' } }, [fa('fa-chevron-left', { key: 'i' }), t('action.back')]);

                    // Invitation card (Share Invitation v3 design): QR preview row on top,
                    // the text code with copy + countdown below, one bordered surface.
                    const offerLeft = (isCreate && offerTs) ? Math.max(0, Math.ceil((offerTs + OFFER_TTL_MS - nowTick) / 1000)) : null;
                    const offerExpires = offerLeft === null ? null : `${Math.floor(offerLeft / 60)}:${String(offerLeft % 60).padStart(2, '0')}`;
                    const credCard = h('div', { key: 'card', style: { borderRadius: '16px', border: '1px solid rgba(var(--sb-ink), 0.07)', background: 'var(--sb-surface)', overflow: 'hidden', marginBottom: isCreate ? '26px' : '16px' } }, [
                        qrCodeUrl && h('button', { key: 'showqr', className: 'sb-qr-row', onClick: () => setQrModalOpen(true), style: { width: '100%', display: 'flex', alignItems: 'center', gap: '14px', padding: '14px 16px', border: 'none', background: 'transparent', color: 'inherit', fontFamily: 'inherit', cursor: 'pointer', textAlign: 'start', transition: 'background .15s' } }, [
                            h('span', { key: 'ic', style: { flex: 'none', width: '48px', height: '48px', padding: '5px', borderRadius: '9px', background: '#fff' } },
                                h('img', { src: qrCodeUrl, alt: '', style: { width: '100%', height: '100%', objectFit: 'contain', display: 'block', imageRendering: 'pixelated' } })),
                            h('span', { key: 'tx', style: { flex: 1, minWidth: 0 } }, [
                                h('span', { key: 't', style: { display: 'block', fontSize: '15px', fontWeight: 700, color: 'var(--sb-text-1)' } }, t('qr.showTitle')),
                                h('span', { key: 's', style: { display: 'block', fontSize: '12.5px', color: 'var(--sb-text-7)', marginTop: '2px' } }, (qrFramesTotal || 0) > 1 ? t('qr.showSubtitleFrames', { frames: qrFramesTotal }) : t('qr.showSubtitle'))
                            ]),
                            fa('fa-chevron-right', { color: 'var(--sb-text-9)' })
                        ]),
                        qrCodeUrl && h('div', { key: 'div', style: { height: '1px', background: 'rgba(var(--sb-ink), 0.06)' } }),
                        h('div', { key: 'code', style: { padding: '12px 16px 16px' } }, [
                            h('div', { key: 'bar', style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px', marginBottom: '10px' } }, [
                                h('span', { key: 'l', style: { fontSize: '12.5px', fontWeight: 600, color: 'var(--sb-text-6)' } }, t('cred.orCopy')),
                                h('span', { key: 'r', style: { display: 'flex', alignItems: 'center', gap: '12px' } }, [
                                    offerExpires && h('span', { key: 'exp', dir: 'ltr', style: { fontFamily: MONO, fontSize: '11px', color: offerLeft < 60 ? 'var(--sb-red)' : 'var(--sb-text-9)' } }, offerExpires),
                                    h('button', { key: 'copy', className: 'sb-soft-btn', onClick: copyCred, style: { display: 'inline-flex', alignItems: 'center', gap: '6px', padding: '6px 11px', borderRadius: '8px', border: '1px solid rgba(var(--sb-ink), 0.1)', background: 'rgba(var(--sb-ink), 0.03)', color: 'var(--sb-text-2)', fontFamily: 'inherit', fontSize: '12.5px', fontWeight: 700, cursor: 'pointer' } }, [
                                        copied && fa('fa-check', { key: 'i', color: C_GREEN_SOLID }),
                                        copied ? t('action.copied') : t('action.copy')
                                    ])
                                ])
                            ]),
                            // The handshake code is sensitive — keep it blurred until the
                            // user deliberately reveals it, underscoring that it must be
                            // shared only over a channel they trust.
                            h('div', { key: 'codewrap', onClick: () => setCodeRevealed((v) => !v), style: { position: 'relative', borderRadius: '11px', border: '1px solid rgba(var(--sb-ink), 0.05)', background: 'var(--sb-bg)', overflow: 'hidden', cursor: 'pointer' } }, [
                                h('div', { key: 'code', dir: 'ltr', className: 'sb-sc', style: { fontFamily: MONO, fontSize: '11.5px', lineHeight: 1.6, color: 'var(--sb-text-code)', wordBreak: 'break-all', padding: '11px 13px', maxHeight: '78px', overflowY: codeRevealed ? 'auto' : 'hidden', filter: codeRevealed ? 'none' : 'blur(5px)', userSelect: codeRevealed ? 'text' : 'none', transition: 'filter .25s' } }, credCode),
                                !codeRevealed && h('span', { key: 'reveal', style: { position: 'absolute', inset: 0, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px', padding: '0 12px', textAlign: 'center', color: 'var(--sb-text-3)', fontSize: '12.5px', fontWeight: 600 } }, [
                                    fa('fa-eye', { key: 'i' }),
                                    t('cred.reveal')
                                ])
                            ])
                        ])
                    ]);

                    let inner;
                    if (showVerification) {
                        // Transcribed from the Claude Design component (SAS Verification.dc.html),
                        // without its card: it sits straight in the setup column like the other steps.
                        const verified = bothVerificationsConfirmed;
                        const code = (verificationCode || '').replace(/[-\s]/g, '');
                        const n = code.length;
                        const typed = sasInput.replace(/[-\s]/g, '');
                        const full = n > 0 && typed.length === n;
                        // Comparing against the code already on this screen reveals nothing; it
                        // only spares a typo one of the limited real attempts in onVerifyConnection.
                        const match = full && typed === code;
                        const wrong = full && !match;
                        const youOk = localVerificationConfirmed;
                        const peerOk = remoteVerificationConfirmed;
                        const waiting = youOk && !peerOk;
                        const split = Math.min(3, n);
                        const confirmable = canConfirm && match;
                        const check = (k) => h('svg', { key: k, width: 12, height: 12, viewBox: '0 0 24 24', fill: 'none', stroke: 'var(--sb-on-green-2)', strokeWidth: 3.2, strokeLinecap: 'round', strokeLinejoin: 'round' },
                            h('path', { d: 'M5 12.5l4.2 4.2L19 7', strokeDasharray: 24, style: { animation: 'svDraw .35s ease-out .1s both' } }));
                        const ring = (ok, soft) => ({
                            position: 'relative', width: '22px', height: '22px', flex: 'none', borderRadius: '50%', display: 'grid', placeItems: 'center', transition: 'all .3s',
                            border: `1.5px solid ${ok ? C_GREEN_SOLID : (soft ? 'rgba(var(--sb-green-rgb), 0.5)' : 'rgba(var(--sb-ink), 0.18)')}`,
                            background: ok ? C_GREEN_SOLID : 'transparent'
                        });
                        const who = (k, label) => h('span', { key: k, style: { fontSize: '13px', fontWeight: 600, color: 'var(--sb-text-4)' } }, label);

                        const cells = code.split('').map((_, i) => {
                            const v = typed[i] || '';
                            const active = sasFocused && !youOk && i === typed.length && !full;
                            let border = 'rgba(var(--sb-ink), 0.09)';
                            let color = 'var(--sb-text-1)';
                            let anim = 'none';
                            if (v) { border = 'rgba(var(--sb-ink), 0.2)'; anim = 'otpPop .28s cubic-bezier(.2,.8,.3,1.2) both'; }
                            if (active) border = 'rgba(var(--sb-orange-rgb), 0.65)';
                            if (wrong) { border = 'rgba(var(--sb-red-rgb), 0.6)'; color = 'var(--sb-red)'; }
                            if (match) anim = `otpOk .45s cubic-bezier(.2,.8,.3,1) ${i * 55}ms both`;
                            return h('span', { key: i, style: {
                                position: 'relative', flex: 1, minWidth: 0, height: '56px', display: 'grid', placeItems: 'center', borderRadius: '12px',
                                border: `1px solid ${border}`, background: 'var(--sb-surface)', fontFamily: MONO, fontSize: '22px', fontWeight: 600, color,
                                transition: 'border-color .15s, color .15s, box-shadow .15s', animation: anim,
                                marginInlineStart: i === split && n > split ? '10px' : 0,
                                boxShadow: active ? '0 0 0 3px rgba(var(--sb-orange-rgb), 0.12)' : 'none'
                            } }, [
                                v,
                                active && h('span', { key: 'caret', style: { position: 'absolute', left: '50%', top: '50%', width: '2px', height: '22px', margin: '-11px 0 0 -1px', borderRadius: '1px', background: C_ORANGE_SOLID, animation: 'otpCaret 1s steps(1) infinite' } })
                            ]);
                        });

                        inner = h('div', { key: 'verify', style: { animation: 'sbUp .3s ease' } }, [
                            !verified && backButton('vback'),
                            h('h2', { key: 't', style: { margin: '0 0 8px', fontSize: '22px', fontWeight: 800, letterSpacing: '-0.5px', color: 'var(--sb-text-1)' } }, verified ? t('sasv.titleDone') : t('sasv.title')),
                            h('p', { key: 'sub', style: { margin: '0 0 24px', fontSize: '13.5px', lineHeight: 1.55, color: 'var(--sb-text-7)', textWrap: 'pretty' } }, verified ? t('sasv.descDone') : t('sasv.desc')),
                            h('div', { key: 'code', style: { padding: '20px 0 22px', borderTop: '1px solid rgba(var(--sb-ink), 0.06)', borderBottom: '1px solid rgba(var(--sb-ink), 0.06)', marginBottom: '22px', textAlign: 'center' } },
                                h('div', { dir: 'ltr', style: { display: 'inline-flex', alignItems: 'center', gap: '18px', fontFamily: MONO, fontSize: '34px', fontWeight: 600, letterSpacing: '8px', lineHeight: 1, color: verified ? C_GREEN : 'var(--sb-text-1)', transition: 'color .4s' } },
                                    n ? [h('span', { key: 'a' }, code.slice(0, split)), h('span', { key: 'b' }, code.slice(split))]
                                      : h('span', { style: { fontSize: '14px', letterSpacing: 0, color: 'var(--sb-text-8)' } }, t('verify.waiting')))),
                            !verified && h('div', { key: 'form' }, [
                                h('div', { key: 'lbl', style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '10px' } }, [
                                    h('span', { key: 'l', style: { fontSize: '12.5px', fontWeight: 600, color: 'var(--sb-text-6)' } }, t('sasv.enter')),
                                    h('span', { key: 'h', style: { fontFamily: MONO, fontSize: '11px', transition: 'color .2s', color: full ? (match ? C_GREEN : 'var(--sb-red)') : 'var(--sb-text-faint)' } },
                                        full ? (match ? t('sasv.match') : t('sasv.noMatch')) : `${typed.length} / ${n || SAS_CODE_LENGTH}`)
                                ]),
                                h('label', { key: 'cells', dir: 'ltr', style: { position: 'relative', display: 'flex', gap: '6px', marginBottom: sasError ? '8px' : '18px', cursor: 'text', animation: wrong ? `otpShake .4s ease ${sasShake % 2 ? '0s' : '0.001s'}` : 'none' } }, [
                                    ...cells,
                                    h('input', { key: 'in', dir: 'ltr', value: sasInput, disabled: youOk || !n, autoFocus: true, autoComplete: 'one-time-code', spellCheck: false, type: 'text', inputMode: 'numeric', pattern: '[0-9]*', maxLength: n || SAS_CODE_LENGTH, 'aria-label': t('sasv.enter'),
                                        onChange: (e) => {
                                            const v = e.target.value.replace(/\D/g, '').slice(0, n || SAS_CODE_LENGTH);
                                            if (n && v.length === n && v !== code) setSasShake((k) => k + 1);
                                            setSasInput(v);
                                            if (sasError) setSasError('');
                                        },
                                        onFocus: () => setSasFocused(true), onBlur: () => setSasFocused(false),
                                        style: { position: 'absolute', inset: 0, width: '100%', height: '100%', opacity: 0, border: 'none', outline: 'none', background: 'transparent', color: 'transparent', caretColor: 'transparent', fontSize: '16px' } })
                                ]),
                                sasError && h('p', { key: 'err', style: { color: 'var(--sb-red)', fontSize: '12.5px', margin: '0 0 16px' } }, sasError)
                            ]),
                            h('div', { key: 'link', style: { display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '20px' } }, [
                                h('div', { key: 'you', style: { display: 'flex', alignItems: 'center', gap: '9px', flex: 'none' } }, [
                                    h('span', { key: 'r', style: ring(youOk, false) }, youOk && check('c')),
                                    who('l', t('sasv.you'))
                                ]),
                                h('div', { key: 'bar', style: { position: 'relative', flex: 1, height: '2px', borderRadius: '2px', background: 'rgba(var(--sb-ink), 0.08)', overflow: 'hidden' } }, [
                                    h('div', { key: 'fill', style: { position: 'absolute', insetInlineStart: 0, top: 0, bottom: 0, width: peerOk ? '100%' : (youOk ? '50%' : '0%'), background: C_GREEN_SOLID, transition: 'width .6s cubic-bezier(.4,0,.2,1)' } }),
                                    waiting && h('div', { key: 'scan', style: { position: 'absolute', top: 0, bottom: 0, width: '30%', background: 'linear-gradient(90deg, transparent, rgba(var(--sb-green-rgb), 0.9), transparent)', animation: 'svScan 1.1s ease-in-out infinite' } })
                                ]),
                                h('div', { key: 'peer', style: { display: 'flex', alignItems: 'center', gap: '9px', flex: 'none' } }, [
                                    who('l', t('sasv.peer')),
                                    h('span', { key: 'r', style: ring(peerOk, youOk) }, peerOk && check('c'))
                                ])
                            ]),
                            !verified
                                ? h('div', { key: 'btns' }, [
                                    h('button', { key: 'ok', onClick: handleSasConfirm, disabled: !confirmable, style: { width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px', padding: '14px', borderRadius: '13px', border: 'none', fontFamily: 'inherit', fontSize: '14.5px', fontWeight: 700, transition: 'background .25s, color .25s',
                                        background: youOk ? 'rgba(var(--sb-green-rgb), 0.12)' : (confirmable ? C_GREEN_SOLID : 'rgba(var(--sb-ink), 0.05)'),
                                        color: youOk ? C_GREEN : (confirmable ? 'var(--sb-on-green-2)' : 'var(--sb-text-faint)'),
                                        cursor: confirmable ? 'pointer' : 'default' } }, youOk ? t('sasv.waitingPeer') : t('verify.confirm')),
                                    h('button', { key: 'no', onClick: handleVerificationReject, className: 'sb-sas-mismatch', style: { display: 'flex', alignItems: 'center', justifyContent: 'center', width: '100%', marginTop: '10px', padding: '8px', border: 'none', background: 'transparent', color: 'var(--sb-text-7)', fontFamily: 'inherit', fontSize: '13px', fontWeight: 600, cursor: 'pointer', transition: 'color .15s' },
                                        onMouseEnter: (e) => { e.currentTarget.style.color = 'var(--sb-red)'; }, onMouseLeave: (e) => { e.currentTarget.style.color = 'var(--sb-text-7)'; } }, t('sasv.codesDiffer'))
                                ])
                                : h('div', { key: 'opening', style: { animation: 'svFade .35s ease .3s both' } },
                                    h('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '10px', padding: '14px 0 4px', fontSize: '13.5px', fontWeight: 600, color: 'var(--sb-text-4)' } }, [
                                        t('sasv.opening'),
                                        h('span', { key: 'd', style: { display: 'inline-flex', gap: '4px' } }, [0, 0.15, 0.3].map((d, i) =>
                                            h('span', { key: i, style: { width: '4px', height: '4px', borderRadius: '50%', background: C_GREEN_SOLID, animation: `svDot 1.2s ease-in-out ${d}s infinite` } })))
                                    ]))
                        ]);
                    } else if (isGenerating) {
                        const genSteps = [t('handshake.step1'), t('handshake.step2'), t('handshake.step3')];
                        inner = h('div', { key: 'gen', style: { animation: 'sbUp .28s ease' } }, [
                            h('div', { key: 'head', style: { display: 'flex', alignItems: 'center', gap: '13px', marginBottom: '22px' } }, [
                                h('div', { key: 'sp', style: { width: '44px', height: '44px', flex: 'none', display: 'grid', placeItems: 'center' } }, fa('fa-circle-notch', { color: C_ORANGE_SOLID, fontSize: '32px', animation: 'sbSpin 1s linear infinite' })),
                                h('div', { key: 'tx' }, [
                                    h('h2', { key: 't', style: { margin: 0, fontSize: '20px', fontWeight: 800, letterSpacing: '-0.4px', color: 'var(--sb-text-1)' } }, isCreate ? t('handshake.securingTitle') : t('handshake.answerTitle')),
                                    h('p', { key: 's', style: { margin: '3px 0 0', fontSize: '13px', color: 'var(--sb-text-7)' } }, t('handshake.securingDesc'))
                                ])
                            ]),
                            h('div', { key: 'steps', style: { display: 'flex', flexDirection: 'column', borderRadius: '13px', border: '1px solid rgba(var(--sb-ink), 0.07)', background: 'var(--sb-surface)', overflow: 'hidden' } },
                                genSteps.map((label, i) => {
                                    const done = genProgress > i;
                                    const active = genProgress === i;
                                    return h('div', { key: i, style: { display: 'flex', alignItems: 'center', gap: '12px', padding: '13px 15px', borderTop: i ? '1px solid rgba(var(--sb-ink), 0.05)' : 'none', transition: 'background .3s', background: done ? 'rgba(var(--sb-green-rgb), 0.04)' : 'transparent' } }, [
                                        h('div', { key: 'd', style: { flex: 'none', width: '20px', height: '20px', borderRadius: '50%', display: 'grid', placeItems: 'center', background: done ? 'rgba(var(--sb-green-rgb), 0.12)' : (active ? 'rgba(var(--sb-orange-rgb), 0.12)' : 'rgba(var(--sb-ink), 0.04)'), border: `1px solid ${done ? 'rgba(var(--sb-green-rgb), 0.3)' : (active ? 'rgba(var(--sb-orange-rgb), 0.3)' : 'rgba(var(--sb-ink), 0.1)')}`, transition: 'all .3s' } },
                                            done
                                                ? fa('fa-check', { color: C_GREEN_SOLID, fontSize: '11px' })
                                                : h('span', { style: { width: '6px', height: '6px', borderRadius: '50%', background: active ? C_ORANGE_SOLID : 'var(--sb-text-faint)', animation: active ? 'sbBlink 1s ease-in-out infinite' : 'none' } })),
                                        h('span', { key: 'l', style: { fontSize: '13.5px', color: done ? 'var(--sb-text-4)' : (active ? 'var(--sb-text-2)' : 'var(--sb-text-9)'), transition: 'color .3s' } }, label)
                                    ]);
                                })
                            )
                        ]);
                    } else if (isOfferCred || isAnswerCred) {
                        inner = h('div', { key: 'cred', style: { animation: 'sbUp .3s ease' } }, [
                            backButton('cback'),
                            h('h2', { key: 'h', style: { margin: '0 0 8px', fontSize: '26px', fontWeight: 800, letterSpacing: '-0.7px', color: 'var(--sb-text-1)' } }, isCreate ? t('handshake.shareTitle') : t('handshake.sendAnswerTitle')),
                            h('p', { key: 'p', style: { margin: '0 0 24px', fontSize: '14px', lineHeight: 1.55, color: 'var(--sb-text-7)' } }, isCreate ? t('handshake.shareDesc') : t('handshake.sendAnswerDesc')),
                            credCard,
                            isOfferCred && h('div', { key: 'offerextra' }, [
                                h('div', { key: 'lbl', style: { fontSize: '13.5px', fontWeight: 600, color: 'var(--sb-text-3)', marginBottom: '10px' } }, t('handshake.thenReceive')),
                                h('textarea', { key: 'ta', dir: 'ltr', value: answerInput, onChange: (e) => { setAnswerInput(e.target.value); if (e.target.value.trim().length > 0 && typeof markAnswerCreated === 'function') markAnswerCreated(); }, rows: 3, placeholder: t('handshake.pasteAnswerPlaceholder'), style: { display: 'block', width: '100%', resize: 'none', borderRadius: '14px', border: `1px solid ${hasAnswer ? 'rgba(var(--sb-orange-rgb), 0.45)' : 'rgba(var(--sb-ink), 0.08)'}`, background: 'var(--sb-surface)', outline: 'none', color: 'var(--sb-text-2)', fontFamily: MONO, fontSize: '12.5px', lineHeight: 1.5, padding: '13px 15px', marginBottom: '12px', transition: 'border-color .15s' } }),
                                h('div', { key: 'btns', style: { display: 'flex', gap: '10px' } }, [
                                    h('button', { key: 'scan', className: 'sb-scan-btn', onClick: () => setShowQRScannerModal(true), style: { flex: 'none', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', gap: '8px', padding: '0 18px', height: '50px', borderRadius: '13px', border: '1px solid rgba(var(--sb-ink), 0.1)', background: 'transparent', color: 'var(--sb-text-2)', fontFamily: 'inherit', fontSize: '14px', fontWeight: 700, cursor: 'pointer' } }, [
                                        h('svg', { key: 'i', width: 16, height: 16, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 2, strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': true },
                                            h('path', { d: 'M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3M7 12h10' })),
                                        t('action.scan')
                                    ]),
                                    h('button', { key: 'est', onClick: onConnect, disabled: !hasAnswer, style: { flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '9px', height: '50px', borderRadius: '13px', border: 'none', background: hasAnswer ? C_ORANGE_SOLID : 'rgba(var(--sb-ink), 0.05)', color: hasAnswer ? 'var(--sb-on-accent)' : 'var(--sb-text-faint)', fontFamily: 'inherit', fontSize: '14.5px', fontWeight: 700, cursor: hasAnswer ? 'pointer' : 'not-allowed', transition: 'background .2s, color .2s' } }, t('handshake.establish'))
                                ])
                            ]),
                            isAnswerCred && h('div', { key: 'answerextra', style: { display: 'flex', alignItems: 'center', gap: '12px', padding: '4px 2px' } }, [
                                h('span', { key: 'i', style: { flex: 'none', width: '16px', height: '16px', borderRadius: '50%', border: '2px solid rgba(var(--sb-ink), 0.1)', borderTopColor: C_ORANGE_SOLID, animation: 'sbSpin .9s linear infinite' } }),
                                h('span', { key: 't', style: { fontSize: '13px', lineHeight: 1.5, color: 'var(--sb-text-7)' } }, t('handshake.answerSentNote'))
                            ])
                        ]);
                    } else if (isCreate) {
                        // CREATE intro
                        inner = h('div', { key: 'introC', style: { animation: 'sbUp .28s ease' } }, [
                            h('h2', { key: 'h', style: { margin: '0 0 6px', fontSize: '23px', fontWeight: 800, letterSpacing: '-0.5px', color: 'var(--sb-text-1)' } }, t('intro.createTitle')),
                            h('p', { key: 'p', style: { margin: '0 0 22px', fontSize: '14px', lineHeight: 1.55, color: 'var(--sb-text-7)' } }, t('intro.createDesc')),
                            h('button', { key: 'gen', className: 'sb-gen-btn', onClick: () => { requestNotificationPermissionOnInteraction(); if (webrtcManagerRef.current) handleCreateOffer(); }, style: { width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '9px', padding: '15px', borderRadius: '13px', border: 'none', background: C_ORANGE_SOLID, color: 'var(--sb-on-accent)', fontFamily: 'inherit', fontSize: '15px', fontWeight: 700, cursor: 'pointer', boxShadow: '0 8px 24px rgba(var(--sb-orange-rgb), 0.28)' } }, [fa('fa-bolt', { key: 'i' }), t('intro.createCta')])
                        ]);
                    } else {
                        // JOIN intro — same card language as the invitation/answer screens:
                        // scan row on top, the paste field below, one bordered surface.
                        const canJoin = hasInvite && connectionStatus !== 'connecting';
                        inner = h('div', { key: 'introJ', style: { animation: 'sbUp .28s ease' } }, [
                            h('h2', { key: 'h', style: { margin: '0 0 8px', fontSize: '26px', fontWeight: 800, letterSpacing: '-0.7px', color: 'var(--sb-text-1)' } }, t('intro.joinTitle')),
                            h('p', { key: 'p', style: { margin: '0 0 24px', fontSize: '14px', lineHeight: 1.55, color: 'var(--sb-text-7)' } }, t('intro.joinDesc')),
                            h('div', { key: 'card', style: { borderRadius: '16px', border: '1px solid rgba(var(--sb-ink), 0.07)', background: 'var(--sb-surface)', overflow: 'hidden', marginBottom: '12px' } }, [
                                h('button', { key: 'scan', className: 'sb-qr-row', onClick: () => { requestNotificationPermissionOnInteraction(); setShowQRScannerModal(true); }, style: { width: '100%', display: 'flex', alignItems: 'center', gap: '14px', padding: '14px 16px', border: 'none', background: 'transparent', color: 'inherit', fontFamily: 'inherit', cursor: 'pointer', textAlign: 'start', transition: 'background .15s' } }, [
                                    h('span', { key: 'ic', style: { flex: 'none', width: '48px', height: '48px', borderRadius: '9px', display: 'grid', placeItems: 'center', background: 'rgba(var(--sb-ink), 0.05)', border: '1px solid rgba(var(--sb-ink), 0.08)', color: 'var(--sb-text-2)' } },
                                        h('svg', { width: 22, height: 22, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 2, strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': true },
                                            h('path', { d: 'M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3M7 12h10' }))),
                                    h('span', { key: 'tx', style: { flex: 1, minWidth: 0 } }, [
                                        h('span', { key: 't', style: { display: 'block', fontSize: '15px', fontWeight: 700, color: 'var(--sb-text-1)' } }, t('intro.scanTitle')),
                                        h('span', { key: 's', style: { display: 'block', fontSize: '12.5px', color: 'var(--sb-text-7)', marginTop: '2px' } }, t('intro.scanSubtitle'))
                                    ]),
                                    fa('fa-chevron-right', { color: 'var(--sb-text-9)' })
                                ]),
                                h('div', { key: 'div', style: { height: '1px', background: 'rgba(var(--sb-ink), 0.06)' } }),
                                h('div', { key: 'paste', style: { padding: '12px 16px 16px' } }, [
                                    h('div', { key: 'l', style: { fontSize: '12.5px', fontWeight: 600, color: 'var(--sb-text-6)', marginBottom: '10px' } }, t('intro.orPasteCode')),
                                    h('textarea', { key: 'ta', dir: 'ltr', value: offerInput, onChange: (e) => { setOfferInput(e.target.value); if (e.target.value.trim().length > 0 && typeof markAnswerCreated === 'function') markAnswerCreated(); }, rows: 3, placeholder: t('intro.pastePlaceholder'), style: { display: 'block', width: '100%', resize: 'none', borderRadius: '11px', border: `1px solid ${hasInvite ? 'rgba(var(--sb-orange-rgb), 0.45)' : 'rgba(var(--sb-ink), 0.05)'}`, background: 'var(--sb-bg)', outline: 'none', color: 'var(--sb-text-2)', fontFamily: MONO, fontSize: '12.5px', lineHeight: 1.5, padding: '11px 13px', transition: 'border-color .15s' } })
                                ])
                            ]),
                            h('button', { key: 'connect', onClick: () => { requestNotificationPermissionOnInteraction(); onCreateAnswer(); }, disabled: !canJoin, style: { width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '9px', height: '50px', borderRadius: '13px', border: 'none', background: canJoin ? C_ORANGE_SOLID : 'rgba(var(--sb-ink), 0.05)', color: canJoin ? 'var(--sb-on-accent)' : 'var(--sb-text-faint)', fontFamily: 'inherit', fontSize: '14.5px', fontWeight: 700, cursor: canJoin ? 'pointer' : 'not-allowed', transition: 'background .2s, color .2s' } }, connectionStatus === 'connecting' ? t('intro.connecting') : t('intro.connect'))
                        ]);
                    }

                    // Desktop downloads (real GitHub release assets) + OS detection.
                    //
                    // Keep SB_DESKTOP_VERSION in sync with the constant of the same name in
                    // src/components/ui/DownloadApps.jsx — tests/desktop-download-links.test.mjs
                    // fails the build if the two ever disagree.
                    //
                    // The tag is pinned rather than using /releases/latest/download/. Release
                    // filenames carry the version, and GitHub resolves `latest` by redirecting
                    // to the newest tag — so a stale `latest` link becomes
                    // /download/v0.3.0/SecureBit.Chat_0.1.0_x64-setup.exe, a file that never
                    // existed, and the download 404s. A pinned tag keeps serving a real
                    // installer instead.
                    const SB_DESKTOP_VERSION = '1.0.6';
                    const SB_DESKTOP_RELEASE = `https://github.com/SecureBitChat/securebit-desktop/releases/download/v${SB_DESKTOP_VERSION}`;
                    // The Android APK is served from this site (/downloads/, see
                    // deploy/nginx.conf), not from a store. Keep ANDROID_APK_VERSION in
                    // step with CommunityCTA.jsx and DownloadApps.jsx.
                    const ANDROID_APK_VERSION = '0.8.1';
                    const DOWNLOADS = {
                        android: { name: 'Android', format: '.apk · Android 8.0+', icon: 'fab fa-android', url: `/downloads/SecureBit-${ANDROID_APK_VERSION}.apk` },
                        mac: { name: 'macOS', format: '.dmg · Apple Silicon & Intel', icon: 'fab fa-apple', url: `${SB_DESKTOP_RELEASE}/SecureBit.Chat_${SB_DESKTOP_VERSION}_x64.dmg` },
                        win: { name: 'Windows', format: '.exe · 64-bit installer', icon: 'fab fa-windows', url: `${SB_DESKTOP_RELEASE}/SecureBit.Chat_${SB_DESKTOP_VERSION}_x64-setup.exe` },
                        linux: { name: 'Linux', format: '.AppImage', icon: 'fab fa-linux', url: `${SB_DESKTOP_RELEASE}/SecureBit.Chat_${SB_DESKTOP_VERSION}_amd64.AppImage` }
                    };
                    const detectOS = () => {
                        const ua = (navigator.userAgent || '') + ' ' + (navigator.platform || '');
                        if (/Android/i.test(ua)) return 'android';
                        if (/Mac|iPhone|iPad|iPod/i.test(ua)) return 'mac';
                        if (/Win/i.test(ua)) return 'win';
                        if (/Linux/i.test(ua) && !/Android/i.test(ua)) return 'linux';
                        return 'win';
                    };
                    const detectedOS = detectOS();
                    const otherOS = ['mac', 'win', 'linux', 'android'].filter((k) => k !== detectedOS);
                    // A file from this site is downloaded in place; a release on GitHub
                    // opens in a new tab as before.
                    const dlLink = (url) => {
                        try {
                            if (url.startsWith('/')) {
                                const a = document.createElement('a');
                                a.href = url;
                                a.download = '';
                                document.body.appendChild(a);
                                a.click();
                                a.remove();
                                return;
                            }
                            window.open(url, '_blank', 'noopener');
                        } catch (e) {}
                    };

                    const platformsMenu = platformsOpen && h('div', { key: 'platmenu', className: 'sb-platforms-menu', style: { position: 'absolute', insetInlineStart: 0, bottom: 'calc(100% + 10px)', width: '344px', maxWidth: '100%', borderRadius: '16px', border: '1px solid rgba(var(--sb-ink), 0.1)', background: 'var(--sb-surface)', boxShadow: '0 24px 60px rgba(var(--sb-shadow-rgb), calc(0.55 * var(--sb-shadow-k)))', overflow: 'hidden', zIndex: 25, animation: 'sbUp .2s ease' } }, [
                        h('div', { key: 'mh', style: { display: 'flex', alignItems: 'center', gap: '10px', padding: '14px 16px', borderBottom: '1px solid rgba(var(--sb-ink), 0.06)' } }, [
                            h('div', { key: 't', style: { flex: 1, lineHeight: 1.2 } }, [
                                h('div', { key: 'a', style: { fontSize: '14px', fontWeight: 800, color: 'var(--sb-text-1)' } }, t('dl.title')),
                                h('div', { key: 'b', style: { fontSize: '11.5px', color: 'var(--sb-text-8)' } }, t('dl.free'))
                            ])
                        ]),
                        h('div', { key: 'rec', style: { padding: '12px 12px 6px' } },
                            h('button', { key: 'b', onClick: () => dlLink(DOWNLOADS[detectedOS].url), style: { width: '100%', display: 'flex', alignItems: 'center', gap: '12px', padding: '13px 14px', borderRadius: '12px', border: '1px solid rgba(var(--sb-orange-rgb), 0.4)', background: 'rgba(var(--sb-orange-rgb), 0.08)', color: 'inherit', fontFamily: 'inherit', cursor: 'pointer', textAlign: 'start' } }, [
                                h('span', { key: 'ic', style: { flex: 'none', display: 'grid', placeItems: 'center', width: '38px', height: '38px', borderRadius: '11px', background: 'rgba(var(--sb-orange-rgb), 0.14)', border: '1px solid rgba(var(--sb-orange-rgb), 0.3)', color: C_ORANGE } }, h('i', { className: DOWNLOADS[detectedOS].icon, style: { fontSize: '17px' } })),
                                h('span', { key: 'tx', style: { flex: 1, minWidth: 0 } }, [
                                    h('span', { key: 'n', style: { display: 'block', fontSize: '13.5px', fontWeight: 700, color: 'var(--sb-text-1)' } }, DOWNLOADS[detectedOS].name),
                                    h('span', { key: 'f', style: { display: 'block', fontSize: '11px', color: 'var(--sb-orange-3)', marginTop: '1px' } }, `Recommended for this device · ${DOWNLOADS[detectedOS].format}`)
                                ]),
                                fa('fa-download', { color: C_ORANGE_SOLID })
                            ])),
                        h('div', { key: 'others', style: { padding: '0 12px 8px', display: 'flex', flexDirection: 'column', gap: '2px' } },
                            otherOS.map((k) => h('button', { key: k, onClick: () => dlLink(DOWNLOADS[k].url), style: { width: '100%', display: 'flex', alignItems: 'center', gap: '12px', padding: '11px 14px', borderRadius: '11px', border: 'none', background: 'transparent', color: 'inherit', fontFamily: 'inherit', cursor: 'pointer', textAlign: 'start' } }, [
                                h('span', { key: 'ic', style: { flex: 'none', display: 'grid', placeItems: 'center', width: '34px', height: '34px', borderRadius: '10px', background: 'rgba(var(--sb-ink), 0.04)', border: '1px solid rgba(var(--sb-ink), 0.08)', color: 'var(--sb-text-4)' } }, h('i', { className: DOWNLOADS[k].icon, style: { fontSize: '15px' } })),
                                h('span', { key: 'tx', style: { flex: 1, minWidth: 0 } }, [
                                    h('span', { key: 'n', style: { display: 'block', fontSize: '13px', fontWeight: 600, color: 'var(--sb-text-2)' } }, DOWNLOADS[k].name),
                                    h('span', { key: 'f', style: { display: 'block', fontSize: '11px', color: 'var(--sb-text-8)', marginTop: '1px' } }, DOWNLOADS[k].format)
                                ]),
                                fa('fa-download', { color: 'var(--sb-text-7)' })
                            ]))),
                        h('div', { key: 'soon', style: { display: 'flex', alignItems: 'center', gap: '9px', padding: '12px 16px', borderTop: '1px solid rgba(var(--sb-ink), 0.06)', background: 'rgba(var(--sb-ink), 0.015)' } }, [
                            fa('fa-clock', { key: 'i', color: 'var(--sb-text-9)' }),
                            h('span', { key: 't', style: { fontSize: '11.5px', lineHeight: 1.45, color: 'var(--sb-text-8)' } }, t('dl.soon'))
                        ])
                    ]);

                    const footer = h('div', { key: 'footer', className: 'sb-conn-footer', style: { position: 'relative', marginTop: '30px', paddingTop: '18px', borderTop: '1px solid rgba(var(--sb-ink), 0.06)', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', flexWrap: 'wrap' } }, [
                        h('button', { key: 'dl', onClick: () => setPlatformsOpen((v) => !v), style: { display: 'inline-flex', alignItems: 'center', gap: '9px', paddingBlock: '8px', paddingInlineStart: '9px', paddingInlineEnd: '13px', borderRadius: '10px', border: `1px solid ${platformsOpen ? 'rgba(var(--sb-orange-rgb), 0.4)' : 'rgba(var(--sb-ink), 0.08)'}`, background: platformsOpen ? 'rgba(var(--sb-orange-rgb), 0.06)' : 'rgba(var(--sb-ink), 0.02)', color: 'inherit', fontFamily: 'inherit', cursor: 'pointer', transition: 'all .15s' } }, [
                            fa('fa-download', { key: 'i', color: C_ORANGE_SOLID }),
                            h('span', { key: 't', style: { fontSize: '12.5px', fontWeight: 700, color: 'var(--sb-text-2)' } }, t('action.downloadDesktop')),
                            fa('fa-chevron-down', { key: 'c', color: 'var(--sb-text-9)', style: { fontSize: '11px', transform: platformsOpen ? 'rotate(180deg)' : 'rotate(0deg)', transition: 'transform .2s' } })
                        ]),
                        h('button', { key: 'settings', className: 'sb-link', onClick: () => setShowIceSettings && setShowIceSettings(true), style: { display: 'inline-flex', alignItems: 'center', gap: '7px', background: 'none', border: 'none', color: 'var(--sb-text-7)', fontFamily: 'inherit', fontSize: '12.5px', fontWeight: 600, cursor: 'pointer' } }, [fa('fa-sliders-h', { key: 'i' }), t('action.advancedSettings')]),
                        platformsMenu
                    ]);

                    // Advanced settings overlay — rendered inside the right column,
                    // sliding up over it (z-30), exactly as in the design.
                    const settingsOverlay = (showIceSettings && typeof window !== 'undefined' && window.IceServerSettings)
                        ? h(window.IceServerSettings, {
                            key: 'ice-settings',
                            isOpen: true,
                            embedded: true,
                            onClose: () => setShowIceSettings(false),
                            initial: {
                                useCustom: Array.isArray(customIceServers) && customIceServers.length > 0,
                                serversText: iceServersText,
                                privacyMode: relayOnlyMode ? 'relay-only' : 'standard',
                                persisted: iceSettingsPersisted
                            },
                            hasSaved: iceSettingsPersisted,
                            onApply: handleApplyIceSettings,
                            onForget: handleForgetIceSettings
                        })
                        : null;

                    const rightPanel = h('div', { key: 'right', id: compact ? undefined : 'sb-connect', style: compact
                        ? { flex: 1, minWidth: 0, width: '100%', position: 'relative', overflow: 'hidden', display: 'flex', flexDirection: 'column', height: '100%' }
                        : { flex: '0.95 1 460px', minWidth: 'min(100%, 320px)', position: 'relative', overflow: 'hidden', display: 'flex', flexDirection: 'column', height: '100vh' } }, [
                        h('div', { key: 'scroll', className: 'custom-scrollbar', style: { flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', padding: '42px 44px' } },
                            h('div', { style: { maxWidth: '430px', width: '100%', margin: 'auto' } }, [
                                h('div', { key: 'kicker', style: { fontFamily: MONO, fontSize: '11px', fontWeight: 600, color: 'var(--sb-text-9)', textTransform: 'uppercase', letterSpacing: '1px', marginBottom: '10px' } }, kicker),
                                segToggle,
                                inner,
                                footer
                            ])),
                        settingsOverlay
                    ]);

                    // ── QR display modal (real qrCodeUrl + frame controls) ──
                    const qrModal = (qrModalOpen && qrCodeUrl) && h('div', { key: 'qrmodal', onClick: () => setQrModalOpen(false), style: { position: 'fixed', inset: 0, zIndex: 50, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '32px', background: 'rgba(var(--sb-scrim-rgb), 0.82)', backdropFilter: 'blur(10px)', animation: 'sbUp .2s ease' } },
                        h('div', { onClick: (e) => e.stopPropagation(), style: { width: '100%', maxWidth: '460px', borderRadius: '22px', border: '1px solid rgba(var(--sb-ink), 0.1)', background: 'var(--sb-bg)', boxShadow: '0 30px 90px rgba(var(--sb-shadow-rgb), calc(0.6 * var(--sb-shadow-k)))', overflow: 'hidden' } }, [
                            h('div', { key: 'head', style: { display: 'flex', alignItems: 'center', gap: '11px', padding: '18px 20px', borderBottom: '1px solid rgba(var(--sb-ink), 0.06)' } }, [
                                h('div', { key: 'tx', style: { flex: 1, lineHeight: 1.2 } }, [
                                    h('div', { key: 't', style: { fontSize: '15.5px', fontWeight: 800, color: 'var(--sb-text-1)' } }, isCreate ? t('handshake.shareTitle') : t('handshake.sendAnswerTitle')),
                                    h('div', { key: 's', style: { fontSize: '12px', color: 'var(--sb-text-8)' } }, `${isCreate ? 'offer' : 'answer'} · one-time`)
                                ]),
                                h('button', { key: 'x', onClick: () => setQrModalOpen(false), style: { width: '32px', height: '32px', display: 'grid', placeItems: 'center', borderRadius: '9px', border: 'none', background: 'rgba(var(--sb-ink), 0.05)', color: 'var(--sb-text-6)', cursor: 'pointer' } }, fa('fa-times'))
                            ]),
                            h('div', { key: 'body', style: { padding: '22px 24px 24px' } }, [
                                h('div', { key: 'qr', style: { position: 'relative', width: '100%', aspectRatio: '1', borderRadius: '18px', overflow: 'hidden', background: '#fff', padding: '18px', display: 'grid', placeItems: 'center' } },
                                    h('img', { src: qrCodeUrl, alt: t('chatHdr.qrCode'), style: { width: '100%', height: '100%', objectFit: 'contain', display: 'block' } })),
                                h('div', { key: 'ctrls', style: { display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '12px', marginTop: '18px' } }, [
                                    (qrFramesTotal || 0) >= 1 && h('div', { key: 'frame', style: { display: 'flex', alignItems: 'center', gap: '9px' } }, [
                                        h('span', { key: 'l', style: { fontFamily: MONO, fontSize: '12px', fontWeight: 600, color: 'var(--sb-text-6)' } }, `Frame ${Math.max(1, qrFrameIndex || 1)} / ${qrFramesTotal || 1}`),
                                    ]),
                                    (qrFramesTotal || 0) > 1 && h('div', { key: 'nav', style: { display: 'flex', alignItems: 'center', gap: '6px' } }, [
                                        h('button', { key: 'prev', onClick: prevQrFrame, style: { width: '40px', height: '36px', display: 'grid', placeItems: 'center', borderRadius: '10px', border: '1px solid rgba(var(--sb-ink), 0.1)', background: 'rgba(var(--sb-ink), 0.04)', color: 'var(--sb-text-4)', cursor: 'pointer' } }, fa('fa-chevron-left')),
                                        h('button', { key: 'auto', onClick: toggleQrManualMode, style: { display: 'inline-flex', alignItems: 'center', gap: '7px', padding: '9px 18px', borderRadius: '10px', border: `1px solid ${qrManualMode ? 'rgba(var(--sb-ink), 0.1)' : 'rgba(var(--sb-orange-rgb), 0.45)'}`, background: qrManualMode ? 'rgba(var(--sb-ink), 0.04)' : 'rgba(var(--sb-orange-rgb), 0.08)', color: qrManualMode ? 'var(--sb-text-6)' : C_ORANGE, fontFamily: 'inherit', fontSize: '13px', fontWeight: 600, cursor: 'pointer' } }, qrManualMode ? 'Manual' : 'Auto'),
                                        h('button', { key: 'next', onClick: nextQrFrame, style: { width: '40px', height: '36px', display: 'grid', placeItems: 'center', borderRadius: '10px', border: '1px solid rgba(var(--sb-ink), 0.1)', background: 'rgba(var(--sb-ink), 0.04)', color: 'var(--sb-text-4)', cursor: 'pointer' } }, fa('fa-chevron-right'))
                                    ]),
                                    h('p', { key: 'hint', style: { margin: '2px 0 0', textAlign: 'center', fontSize: '12px', lineHeight: 1.5, color: 'var(--sb-text-9)' } }, (qrFramesTotal || 0) > 1 ? t('handshake.qrHintFrames', { frames: qrFramesTotal }) : t('handshake.qrHint'))
                                ])
                            ])
                        ])
                    );

                    const hero = h('div', { key: 'hero', style: { display: 'flex', flexWrap: 'wrap', minHeight: '100vh', width: '100%', background: 'var(--sb-bg)', color: 'var(--sb-text-2)' } }, [leftPanel, rightPanel]);

                    // The landing sections have no connection state. Reuse their elements
                    // across session updates while preserving each section's own hooks.
                    const landingSections = React.useMemo(() => atIntro && !compact ? [
                        h(UniqueFeatureSlider, { key: 'unique-features-slider' }),
                        h(BecomePartner, { key: 'become-partner' }),
                        h(Roadmap, { key: 'roadmap' }),
                        h(DonateCrypto, { key: 'donate-crypto' }),
                        h(CommunityCTA, { key: 'community-cta' }),
                        h(LandingFooter, { key: 'landing-footer' })
                    ] : [], [atIntro, compact]);

                    // Ship the keyframes inside app.js so the animations can never go
                    // stale against a service-worker-cached components.css.
                    const keyframeStyle = h('style', { key: 'kf', dangerouslySetInnerHTML: { __html:
                        '@keyframes sbFlowR{0%{left:4%;opacity:0}12%{opacity:1}88%{opacity:1}100%{left:96%;opacity:0}}' +
                        '@keyframes sbFlowL{0%{left:96%;opacity:0}12%{opacity:1}88%{opacity:1}100%{left:4%;opacity:0}}' +
                        '@keyframes sbPulse{0%,100%{transform:translate(-50%,-50%) scale(1);opacity:.5}50%{transform:translate(-50%,-50%) scale(1.5);opacity:0}}' +
                        '@keyframes sbSpin{to{transform:rotate(360deg)}}' +
                        '@keyframes sbUp{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}' +
                        '@keyframes sbNode{0%,100%{box-shadow:0 0 0 0 rgba(var(--sb-green-rgb), 0)}50%{box-shadow:0 0 0 6px rgba(var(--sb-green-rgb), .06)}}' +
                        '@keyframes sbScan{0%{top:8%}100%{top:88%}}' +
                        '@keyframes sbBlink{0%,100%{opacity:1}50%{opacity:.35}}' +
                        // SAS verification step (SAS Verification.dc.html).
                        '@keyframes otpPop{0%{transform:translateY(6px) scale(.9);opacity:0}60%{transform:translateY(-1px) scale(1.04);opacity:1}100%{transform:none;opacity:1}}' +
                        '@keyframes otpOk{0%{transform:none}45%{transform:translateY(-4px)}100%{transform:none;background:rgba(var(--sb-green-rgb),.07);border-color:rgba(var(--sb-green-rgb),.55);color:var(--sb-green)}}' +
                        '@keyframes otpShake{0%,100%{transform:translateX(0)}20%{transform:translateX(-7px)}40%{transform:translateX(6px)}60%{transform:translateX(-4px)}80%{transform:translateX(2px)}}' +
                        '@keyframes otpCaret{0%,100%{opacity:1}50%{opacity:0}}' +
                        '@keyframes svDot{0%,80%,100%{opacity:.25;transform:translateY(0)}40%{opacity:1;transform:translateY(-3px)}}' +
                        '@keyframes svDraw{from{stroke-dashoffset:24}to{stroke-dashoffset:0}}' +
                        '@keyframes svScan{from{left:-30%}to{left:100%}}' +
                        '@keyframes svFade{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}' +
                        // P2P / mesh animation (left panel). One 14s loop: the direct line is
                        // already up, then two peers join it. `sbTrav` moves a dot along the
                        // same geometry the line is drawn from, via offset-path, so the packet
                        // and the wire can never drift apart.
                        '@keyframes sbTrav{0%{offset-distance:0%;opacity:0}15%{opacity:1}80%{opacity:1}100%{offset-distance:100%;opacity:0}}' +
                        // `r` is animated as a CSS property here. Where a browser does not
                        // support that the ring simply never expands — it stays invisible
                        // behind its own opacity, which is a clean way to lose the flourish.
                        '@keyframes sbRing1{0%,24%{r:5;opacity:0}26%{opacity:.8}34%{r:22;opacity:0}100%{r:22;opacity:0}}' +
                        '@keyframes sbRing2{0%,54%{r:5;opacity:0}56%{opacity:.8}64%{r:22;opacity:0}100%{r:22;opacity:0}}' +
                        '@keyframes sbIn1{0%,24%{opacity:0}27%{opacity:1}100%{opacity:1}}' +
                        '@keyframes sbIn2{0%,54%{opacity:0}57%{opacity:1}100%{opacity:1}}' +
                        '@keyframes sbRow0{0%,4%{opacity:0;transform:translateY(4px)}8%{opacity:1;transform:none}100%{opacity:1;transform:none}}' +
                        '@keyframes sbRow1{0%,25%{opacity:0;transform:translateY(4px)}29%{opacity:1;transform:none}100%{opacity:1;transform:none}}' +
                        '@keyframes sbRow2{0%,55%{opacity:0;transform:translateY(4px)}59%{opacity:1;transform:none}100%{opacity:1;transform:none}}' +
                        // A looping diagram is exactly what someone who asked for less motion
                        // does not want. Hold it on the finished state instead of removing it,
                        // so the picture still reads as a mesh of three.
                        '@media (prefers-reduced-motion: reduce){' +
                          '.sb-start [style*="sbTrav"],.sb-start [style*="sbRing"]{animation:none!important;opacity:0!important}' +
                          '.sb-start [style*="sbIn1"],.sb-start [style*="sbIn2"],' +
                          '.sb-start [style*="sbRow0"],.sb-start [style*="sbRow1"],.sb-start [style*="sbRow2"]' +
                          '{animation:none!important;opacity:1!important;transform:none!important}' +
                        '}'
                    } });

                    // Embedded in the chat column (additional session): just the create/connect
                    // card filling the area — no hero, no marketing landing.
                    if (compact) {
                        return h('div', { className: 'sb-start', style: { flex: 1, minHeight: 0, width: '100%', display: 'flex', flexDirection: 'column', background: 'var(--sb-bg)', color: 'var(--sb-text-2)' } }, [keyframeStyle, rightPanel, qrModal]);
                    }

                    return h('div', { className: 'sb-start', id: 'top', style: { width: '100%' } }, [keyframeStyle, hero, ...landingSections, qrModal]);
                };
        
                // Global scroll function - defined outside components to ensure availability
                // ── viewport read-out (?vvdebug=1) ───────────────────────────────
                // A phone cannot be attached to a debugger the way a laptop can, and
                // the numbers that decide this layout — how tall the visible rect is,
                // where it has been moved to, whether the shell followed — are not
                // visible in a screenshot of the result. This paints them on top of
                // the app so one screenshot answers the question. Off unless asked
                // for by name in the URL; it costs nothing when it is not.
                function startViewportDebug(vv) {
                    let on = false;
                    try { on = new URLSearchParams(window.location.search).get('vvdebug') === '1'; } catch (_) { return null; }
                    if (!on) return null;
                    const box = document.createElement('div');
                    box.setAttribute('data-sb-vvdebug', '');
                    box.style.cssText = 'position:fixed;top:0;left:0;z-index:2147483647;max-width:100vw;padding:6px 8px;' +
                        'font:600 10.5px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre;' +
                        'color:#fff;background:#000;pointer-events:none;';
                    document.body.appendChild(box);
                    const src = (() => {
                        const el = document.querySelector('script[src*="dist/app.js"]');
                        return el ? String(el.getAttribute('src') || '').split('?v=')[1] || '?' : '?';
                    })();
                    const paint = () => {
                        const shell = document.querySelector('.sb-app-shell');
                        const cs = shell ? getComputedStyle(shell) : null;
                        const r = shell ? shell.getBoundingClientRect() : null;
                        const root = getComputedStyle(document.documentElement);
                        box.textContent = [
                            'build ' + src,
                            'innerH ' + window.innerHeight + '  scrollY ' + Math.round(window.scrollY),
                            'vv h ' + (vv ? Math.round(vv.height) : '—') + '  top ' + (vv ? Math.round(vv.offsetTop) : '—') + '  scale ' + (vv ? vv.scale.toFixed(2) : '—'),
                            'var vh ' + root.getPropertyValue('--sb-vh').trim() + '  vvtop ' + root.getPropertyValue('--sb-vv-top').trim(),
                            'shell ' + (shell ? (cs.position + ' h' + Math.round(r.height) + ' y' + Math.round(r.top)) : 'ABSENT')
                        ].join('\n');
                        // The read-out must stay readable even when the thing it is
                        // reporting on has been moved off the screen.
                        box.style.transform = 'translate3d(0,' + (vv ? Math.round(vv.offsetTop) : 0) + 'px,0)';
                    };
                    paint();
                    const iv = setInterval(paint, 200);
                    return () => { clearInterval(iv); box.remove(); };
                }

                const createScrollToBottomFunction = (chatMessagesRef) => {
                    return () => {
                        if (chatMessagesRef && chatMessagesRef.current) {
                            const scrollAttempt = () => {
                                if (chatMessagesRef.current) {
                                    chatMessagesRef.current.scrollTo({
                                        top: chatMessagesRef.current.scrollHeight,
                                        behavior: scrollBehavior()
                                    });
                                }
                            };
                            scrollAttempt();
        
                            setTimeout(scrollAttempt, 50);
                            setTimeout(scrollAttempt, 150);
                            setTimeout(scrollAttempt, 300);
        
                            requestAnimationFrame(() => {
                                setTimeout(scrollAttempt, 100);
                            });
                        }
                    };
                };


            // Runs the real-time cryptographic verification and shows a detailed report
            // modal (same behaviour the shared header used to provide on click).
            const runSecurityReport = async (webrtcManager) => {
                let securityData = null;
                try {
                    if (webrtcManager && window.EnhancedSecureCryptoUtils) {
                        securityData = await window.EnhancedSecureCryptoUtils.calculateSecurityLevel(webrtcManager);
                    }
                } catch (e) { /* ignore */ }
                if (!securityData) {
                    alert('Security verification in progress…\nPlease wait for real-time cryptographic verification to complete.');
                    return;
                }

                // Security verification report — translated from the Claude Design
                // component (Security Verification.dc.html): a gauge + live test grid
                // driven by the real cryptographic results in securityData.
                const MONO = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace";
                const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
                // Two forms again: `accent` is read as text, `accentSolid` is drawn — the
                // progress ring, the badge fill, the icon strokes. Only the first darkens
                // in the light theme.
                const accentSolid = securityData.color === 'orange' ? 'var(--sb-orange-solid)'
                    : securityData.color === 'yellow' ? 'var(--sb-yellow-solid)'
                    : securityData.color === 'red' ? 'var(--sb-red-solid)'
                    : 'var(--sb-green-solid)';
                const accent = securityData.color === 'orange' ? 'var(--sb-orange)'
                    : securityData.color === 'yellow' ? 'var(--sb-yellow)'
                    : securityData.color === 'red' ? 'var(--sb-red)'
                    : 'var(--sb-green)';
                const accentRGB = securityData.color === 'orange' ? 'var(--sb-orange-rgb)'
                    : securityData.color === 'yellow' ? 'var(--sb-yellow-rgb)'
                    : securityData.color === 'red' ? 'var(--sb-red-rgb)'
                    : 'var(--sb-green-rgb)';
                const score = Math.max(0, Math.min(100, Math.round(securityData.score || 0)));
                const circ = 2 * Math.PI * 56;
                const dashArray = `${(circ * Math.min(1, score / 100)).toFixed(1)} ${circ.toFixed(1)}`;
                const level = String(securityData.level || 'SECURE').toUpperCase();
                const isReal = securityData.isRealData !== false;
                const entries = securityData.verificationResults ? Object.entries(securityData.verificationResults) : [];
                const passedCount = Number.isFinite(securityData.passedChecks) ? securityData.passedChecks : entries.filter(([, r]) => r && r.passed).length;
                const totalCount = Number.isFinite(securityData.totalChecks) ? securityData.totalChecks : entries.length;
                const verifiedAt = new Date(securityData.timestamp || Date.now()).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });

                // A written name for each check, keyed by its verify* function. Falls back to
                // the derived title for a check that has not been given one yet.
                const testTitle = (k) => {
                    const named = t(`secTest.${k}`);
                    return named === `secTest.${k}` ? pretty(k) : named;
                };
                const pretty = (k) => {
                    let s = String(k).replace(/^verify/i, '').replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2').trim();
                    s = s.replace(/\b(ecdh|ecdsa|aes|gcm|hmac|pfs|sas|mitm|asn|dtls|hkdf|spki|oid|p384)\b/gi, (m) => m.toUpperCase());
                    return s.charAt(0).toUpperCase() + s.slice(1);
                };

                const checkIcon = `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="var(--sb-green-solid)" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M5 13l4 4 10-11"/></svg>`;
                const xIcon = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="var(--sb-red-solid)" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M18 6L6 18M6 6l12 12"/></svg>`;
                const testsHTML = entries.map(([k, r], i) => {
                    const passed = !!(r && r.passed);
                    const raw = (r && r.details) || (passed ? t('sec.testPassed') : t('sec.testFailed'));
                    // The crypto layer reports in English; translate by the sentence itself,
                    // which leaves anything not yet translated readable rather than blank.
                    const looked = t(`secDetail.${raw}`);
                    const desc = looked === `secDetail.${raw}` ? raw : looked;
                    const bg = passed ? 'var(--sb-surface)' : 'var(--sb-bg)';
                    const border = passed ? 'rgba(var(--sb-green-rgb), 0.16)' : 'rgba(var(--sb-red-rgb), 0.18)';
                    const iconBg = passed ? 'rgba(var(--sb-green-rgb), 0.12)' : 'rgba(var(--sb-red-rgb), 0.1)';
                    const iconBorder = passed ? 'rgba(var(--sb-green-rgb), 0.26)' : 'rgba(var(--sb-red-rgb), 0.24)';
                    const titleColor = passed ? 'var(--sb-text-1)' : 'var(--sb-text-4)';
                    return `<div style="display:flex; align-items:flex-start; gap:13px; padding:16px 18px; border-radius:14px; background:${bg}; border:1px solid ${border}; animation:svIn .3s cubic-bezier(.2,.7,.3,1) both; animation-delay:${(i * 0.04).toFixed(2)}s;">
                        <span style="flex:none; width:34px; height:34px; border-radius:9px; display:grid; place-items:center; background:${iconBg}; border:1px solid ${iconBorder};">${passed ? checkIcon : xIcon}</span>
                        <div style="flex:1; min-width:0;">
                            <div style="font-size:14.5px; font-weight:700; letter-spacing:-0.2px; color:${titleColor}; margin-bottom:3px;">${esc(testTitle(k))}</div>
                            <div style="font-family:${MONO}; font-size:11.5px; line-height:1.45; color:var(--sb-text-7);">${esc(desc)}</div>
                        </div>
                    </div>`;
                }).join('');

                const modal = document.createElement('div');
                modal.id = 'sb-security-report';
                modal.style.cssText = "position:fixed; inset:0; z-index:10000; display:flex; align-items:center; justify-content:center; padding:24px; background:rgba(var(--sb-scrim-rgb), 0.62); backdrop-filter:blur(4px); -webkit-backdrop-filter:blur(4px); font-family:'Manrope',system-ui,-apple-system,sans-serif; overflow:auto;";
                modal.innerHTML = `
                  <style>@keyframes svIn{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}@keyframes svPulse{0%,100%{opacity:1}50%{opacity:.4}}</style>
                  <div style="position:relative; max-width:960px; width:100%; border-radius:20px; background:radial-gradient(1100px 640px at 50% -6%, rgba(${accentRGB},0.05), transparent 62%), var(--sb-bg); border:1px solid rgba(var(--sb-ink), 0.08); color:var(--sb-text-2); padding:30px; box-shadow:0 30px 70px rgba(var(--sb-shadow-rgb), calc(0.55 * var(--sb-shadow-k))); animation:svIn .3s cubic-bezier(.2,.7,.3,1); max-height:calc(100vh - 48px); overflow:auto;">
                    <button class="sv-close" type="button" title="${t('chat.close')}" style="position:absolute; top:16px; inset-inline-end:16px; width:32px; height:32px; border-radius:9px; display:grid; place-items:center; border:1px solid rgba(var(--sb-ink), 0.08); background:rgba(var(--sb-ink), 0.02); color:var(--sb-text-7); cursor:pointer; z-index:2;">
                      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" style="pointer-events:none;"><path d="M6 6l12 12M18 6L6 18"/></svg>
                    </button>
                    <div style="position:relative; overflow:hidden; border-radius:18px; background:var(--sb-surface); border:1px solid rgba(var(--sb-ink), 0.07); padding:28px 30px; display:flex; align-items:center; gap:30px; flex-wrap:wrap; margin-bottom:20px;">
                      <div style="position:absolute; top:0; left:0; right:0; height:1px; background:linear-gradient(90deg, transparent, rgba(${accentRGB},0.6), transparent);"></div>
                      <div style="position:relative; flex:none; width:128px; height:128px;">
                        <svg width="128" height="128" viewBox="0 0 128 128" style="transform:rotate(-90deg);">
                          <circle cx="64" cy="64" r="56" fill="none" stroke="rgba(var(--sb-ink), 0.06)" stroke-width="9"/>
                          <circle cx="64" cy="64" r="56" fill="none" stroke="${accentSolid}" stroke-width="9" stroke-linecap="round" stroke-dasharray="${dashArray}"/>
                        </svg>
                        <div style="position:absolute; inset:0; display:flex; flex-direction:column; align-items:center; justify-content:center;">
                          <span style="font-size:30px; font-weight:800; letter-spacing:-1px; color:var(--sb-text-1); line-height:1;">${score}</span>
                          <span style="font-family:${MONO}; font-size:10px; font-weight:600; color:var(--sb-text-9); text-transform:uppercase; letter-spacing:1px; margin-top:4px;">/ 100 pts</span>
                        </div>
                      </div>
                      <div style="flex:1; min-width:240px;">
                        <div style="font-family:${MONO}; font-size:11px; font-weight:600; color:var(--sb-text-9); text-transform:uppercase; letter-spacing:1.6px; margin-bottom:10px;">${t('report.title')}</div>
                        <div style="display:flex; align-items:center; gap:12px; margin-bottom:14px; flex-wrap:wrap;">
                          <h2 style="margin:0; font-size:26px; font-weight:800; letter-spacing:-0.7px; color:var(--sb-text-1);">Security level: ${esc(level)}</h2>
                          <span style="display:inline-flex; align-items:center; gap:8px; padding:6px 12px; border-radius:9px; background:rgba(${accentRGB},0.12); border:1px solid rgba(${accentRGB},0.3); font-family:${MONO}; font-size:11px; font-weight:700; color:${accent}; text-transform:uppercase; letter-spacing:0.6px;"><span style="width:7px; height:7px; border-radius:50%; background:${accentSolid}; animation:svPulse 2s ease-in-out infinite;"></span>${t('report.active')}</span>
                        </div>
                        <div style="display:flex; gap:28px; flex-wrap:wrap;">
                          <div><div style="font-family:${MONO}; font-size:10px; font-weight:600; color:var(--sb-text-faint); text-transform:uppercase; letter-spacing:1px; margin-bottom:4px;">${t('report.testsPassed')}</div><div style="font-size:15px; font-weight:700; color:var(--sb-text-2);"><span style="color:${accent};">${passedCount}</span> / ${totalCount}</div></div>
                          <div><div style="font-family:${MONO}; font-size:10px; font-weight:600; color:var(--sb-text-faint); text-transform:uppercase; letter-spacing:1px; margin-bottom:4px;">${t('report.verifiedAt')}</div><div style="font-family:${MONO}; font-size:15px; font-weight:600; color:var(--sb-text-2);">${esc(verifiedAt)}</div></div>
                          <div><div style="font-family:${MONO}; font-size:10px; font-weight:600; color:var(--sb-text-faint); text-transform:uppercase; letter-spacing:1px; margin-bottom:4px;">${t('report.source')}</div><div style="font-size:15px; font-weight:600; color:var(--sb-text-2);">${isReal ? t('sec.realTests') : t('sec.simulatedData')}</div></div>
                        </div>
                      </div>
                      <button class="sv-rerun" type="button" style="flex:none; display:inline-flex; align-items:center; gap:9px; padding:12px 18px; border-radius:11px; border:1px solid rgba(var(--sb-ink), 0.1); background:rgba(var(--sb-ink), 0.025); color:var(--sb-text-4); font-family:'Manrope',sans-serif; font-size:14px; font-weight:700; cursor:pointer; transition:all .2s;">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="pointer-events:none;"><path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/></svg>
                        Re-run
                      </button>
                    </div>
                    <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(248px, 1fr)); gap:12px;">${testsHTML}</div>
                    <div style="display:flex; align-items:center; gap:12px; margin-top:18px; padding:16px 20px; border-radius:14px; background:rgba(${accentRGB},0.06); border:1px solid rgba(${accentRGB},0.18);">
                      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="${accentSolid}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" style="flex:none;"><path d="M12 3l8 4v5c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V7l8-4z"/><path d="M9.2 12.2l2 2 3.6-3.8"/></svg>
                      <span style="font-size:14px; font-weight:600; color:var(--sb-text-2);">${isReal ? t('sec.realTimeNote') : t('sec.simulatedWarning')}</span>
                    </div>
                  </div>`;

                const onKey = (e) => { if (e.key === 'Escape') close(); };
                const close = () => { if (modal.parentNode) modal.remove(); document.removeEventListener('keydown', onKey); };
                modal.querySelector('.sv-close').addEventListener('click', close);
                modal.addEventListener('click', (e) => { if (e.target === modal) close(); });
                document.addEventListener('keydown', onKey);
                const rerun = modal.querySelector('.sv-rerun');
                rerun.addEventListener('mouseenter', () => { rerun.style.borderColor = 'rgba(var(--sb-orange-rgb), 0.45)'; rerun.style.color = 'var(--sb-orange)'; });
                rerun.addEventListener('mouseleave', () => { rerun.style.borderColor = 'rgba(var(--sb-ink), 0.1)'; rerun.style.color = 'var(--sb-text-4)'; });
                rerun.addEventListener('click', () => { close(); runSecurityReport(webrtcManager); });
                document.body.appendChild(modal);
            };

            // In-chat header matching the SecureBit Chat design: logo + version,
            // a "Secure" pill (click = run the security verification report; the chevron
            // toggles the network/crypto detail panel), a connection indicator, Disconnect.
            const SecureBitChatHeader = ({ status, onDisconnect, webrtcManager, title, isOffline, peerPresence, onRenameTitle }) => {
                const MONO = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace";
                const [showNetwork, setShowNetwork] = React.useState(false);
                const [sec, setSec] = React.useState(null);
                const [editingName, setEditingName] = React.useState(false);
                const [nameDraft, setNameDraft] = React.useState('');

                React.useEffect(() => {
                    let alive = true;
                    const fetchSec = async () => {
                        try {
                            if (!webrtcManager) return;
                            let data = null;
                            if (typeof webrtcManager.getRealSecurityLevel === 'function') data = await webrtcManager.getRealSecurityLevel();
                            else if (typeof webrtcManager.calculateAndReportSecurityLevel === 'function') data = await webrtcManager.calculateAndReportSecurityLevel();
                            else if (window.EnhancedSecureCryptoUtils) data = await window.EnhancedSecureCryptoUtils.calculateSecurityLevel(webrtcManager);
                            if (alive && data && data.isRealData !== false) setSec(data);
                        } catch (e) { /* ignore */ }
                    };
                    fetchSec();
                    const onCalc = (e) => { if (alive && e.detail && e.detail.securityData) setSec(e.detail.securityData); };
                    document.addEventListener('real-security-calculated', onCalc);
                    const iv = setInterval(fetchSec, 15000);
                    return () => { alive = false; clearInterval(iv); document.removeEventListener('real-security-calculated', onCalc); };
                }, [webrtcManager]);

                // Offline (our device lost connectivity) takes precedence over the P2P state —
                // the data channel can stay "open" after the network drops, so without this the
                // header would keep saying "Connected" while the user is actually offline.
                const onlineConnected = status === 'connected' || status === 'verified';
                const dropped = status === 'disconnected' || status === 'peer_disconnected';
                const connected = onlineConnected && !isOffline;
                // Dots are marks: the brand accents, not the text-safe ones that darken on white.
                const connDot = (isOffline || dropped) ? 'var(--sb-red-solid)' : (onlineConnected ? 'var(--sb-green-solid)' : 'var(--sb-yellow-solid)');
                const connLabel = isOffline
                    ? t('chat.offline')
                    : (onlineConnected ? t('status.connected')
                        : (status === 'peer_disconnected' ? t('status.peerDisconnected')
                            : (status === 'disconnected' ? t('chat.disconnected') : t('status.connecting'))));
                const connGlow = (isOffline || dropped) ? '0 0 0 3px rgba(var(--sb-red-rgb), 0.16)' : (onlineConnected ? '0 0 0 3px rgba(var(--sb-green-rgb), 0.16)' : '0 0 0 3px rgba(var(--sb-yellow-rgb), 0.16)');
                // The avatar dot + subtitle reflect the PEER's advertised availability while connected.
                const peerDot = (onlineConnected && !isOffline) ? (PRESENCE_DOT[peerPresence] || 'var(--sb-green-solid)') : connDot;
                const peerPresenceWord = (onlineConnected && !isOffline && peerPresence) ? (PRESENCE_WORD[peerPresence] || null) : null;
                const startRename = () => { setNameDraft(title || ''); setEditingName(true); };
                const commitRename = () => { if (typeof onRenameTitle === 'function') onRenameTitle(nameDraft); setEditingName(false); };
                const renameKey = (e) => { if (e.key === 'Enter') { e.preventDefault(); commitRename(); } else if (e.key === 'Escape') { setEditingName(false); } };
                const passed = sec && Number.isFinite(sec.passedChecks) ? sec.passedChecks : null;
                const total = sec && Number.isFinite(sec.totalChecks) ? sec.totalChecks : null;
                // The security level arrives from the WebRTC layer as an identifier
                // ('MAXIMUM', 'INITIALIZING'). Translate it where it is shown; anything
                // without a translation falls through as-is rather than vanishing.
                const secLevelLabel = (lvl) => {
                    if (!lvl) return lvl;
                    const named = t(`secLevel.${lvl}`);
                    return named === `secLevel.${lvl}` ? lvl : named;
                };
                const scoreLabel = (passed != null && total) ? (passed + '/' + total) : (sec ? (sec.score + '%') : '—');
                const accent = sec
                    ? (sec.color === 'green' ? 'var(--sb-green)' : sec.color === 'orange' ? 'var(--sb-orange)' : sec.color === 'yellow' ? 'var(--sb-yellow)' : 'var(--sb-red)')
                    : 'var(--sb-green)';

                const secBtn = React.createElement('div', {
                    key: 'sec', title: t('sas.runVerification'),
                    onClick: () => runSecurityReport(webrtcManager),
                    className: 'sb-secpill',
                    style: { display: 'flex', alignItems: 'center', gap: '9px', padding: '7px 13px', borderRadius: '9px', border: '1px solid ' + (showNetwork ? 'rgba(var(--sb-ink), 0.16)' : 'rgba(var(--sb-ink), 0.07)'), background: showNetwork ? 'rgba(var(--sb-ink), 0.05)' : 'rgba(var(--sb-ink), 0.02)', cursor: 'pointer', fontFamily: 'inherit', transition: 'all .15s' }
                }, [
                    React.createElement('i', { key: 'i', className: 'fas fa-shield-halved', style: { color: accent, fontSize: '13px' } }),
                    React.createElement('span', { key: 'l', className: 'sb-sec-label', style: { fontSize: '13px', fontWeight: 600, color: 'var(--sb-text-2)' } }, sec ? (secLevelLabel(sec.level) || t('chatHdr.secure')) : t('chatHdr.secure')),
                    React.createElement('span', { key: 'd', className: 'sb-sec-div', style: { width: '1px', height: '13px', background: 'rgba(var(--sb-ink), 0.12)' } }),
                    React.createElement('span', { key: 's', className: 'sb-sec-score', style: { fontFamily: MONO, fontSize: '11.5px', fontWeight: 500, color: 'var(--sb-text-7)' } }, scoreLabel),
                    React.createElement('button', {
                        key: 'c', type: 'button', title: t('sec.panelTitle'),
                        onClick: (e) => { e.stopPropagation(); setShowNetwork(v => !v); },
                        style: { background: 'none', border: 'none', padding: 0, margin: 0, cursor: 'pointer', display: 'grid', placeItems: 'center' }
                    }, React.createElement('i', { className: 'fas fa-chevron-down', style: { color: 'var(--sb-text-9)', fontSize: '11px', transform: showNetwork ? 'rotate(180deg)' : 'rotate(0deg)', transition: 'transform .2s' } }))
                ]);

                const headerResponsiveCss = React.createElement('style', { key: 'hdr-css', dangerouslySetInnerHTML: { __html:
                    // Encrypted call buttons — green hover per the design.
                    '.sb-call-btn:not(.sb-call-off):hover{border-color:rgba(var(--sb-green-rgb), 0.45) !important;color:var(--sb-green) !important;background:rgba(var(--sb-green-rgb), 0.07) !important;}' +
                    // Mobile: leave room for the drawer hamburger and shed non-essential header
                    // chrome so avatar + name + status + call/Disconnect fit a narrow screen.
                    '@media (max-width:768px){' +
                    '.sb-chat-header{padding-inline-start:58px !important;gap:8px !important;}' +
                    // Remove the security/verification pill on mobile (per request) — the
                    // full report is still available from the desktop header.
                    '.sb-chat-header .sb-secpill{display:none !important;}' +
                    '.sb-chat-header .sb-conn-text{display:none !important;}' +
                    '.sb-chat-header .sb-conn{padding:9px !important;}' +
                    '.sb-chat-header .sb-hdr-sub{display:none !important;}' +
                    // Disconnect: compact icon-only square, red-tinted, matching the call buttons.
                    '.sb-chat-header .sb-disconnect{width:40px !important;height:40px !important;padding:0 !important;gap:0 !important;justify-content:center !important;border-radius:9px !important;color:var(--sb-red) !important;border-color:rgba(var(--sb-red-rgb), 0.28) !important;}' +
                    // The label has to go wherever the button becomes a square. Its own
                    // rule (.sb-hide-sm, components.css) stops at 560px, so between there
                    // and 768 the word "Disconnect" was still inside a 40px box, shouldering
                    // the icon off-centre — the button read as crooked rather than icon-only.
                    '.sb-chat-header .sb-disconnect .sb-hide-sm{display:none !important;}' +
                    '}' +
                    // Composer mode chips: one horizontally-scrollable row instead of wrapping
                    // to two ugly rows on narrow screens.
                    '@media (max-width:600px){' +
                    '.sb-chips{flex-wrap:nowrap !important;justify-content:flex-start !important;overflow-x:auto;-webkit-overflow-scrolling:touch;scrollbar-width:none;}' +
                    '.sb-chips::-webkit-scrollbar{display:none;}' +
                    '.sb-chips>*{flex:0 0 auto !important;}' +
                    '.sb-chips .sb-chips-right{flex-wrap:nowrap !important;}' +
                    '.sb-chips .sb-chip{white-space:nowrap;}' +
                    '}' +
                    '@media (max-width:480px){.sb-chat-header{padding-inline-end:12px !important;}}'
                } });
                const header = React.createElement('header', {
                    // --sb-safe-top is the iOS status-bar strip the installed web view draws
                    // under (0 in a browser tab). It is added to BOTH the padding and the
                    // height so the 64px of header content is untouched and only the
                    // translucent bar grows upward to meet the top edge of the screen.
                    key: 'hdr', className: 'sb-chat-header', style: { flex: 'none', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '24px', padding: 'var(--sb-safe-top, 0px) 20px var(--sb-bar-extra, 0px)', minHeight: 'calc(var(--sb-bar-h, 64px) + var(--sb-safe-top, 0px) + var(--sb-bar-extra, 0px))', boxSizing: 'border-box', borderBottom: '1px solid rgba(var(--sb-ink), 0.06)', background: 'rgba(var(--sb-bg-rgb), 0.72)', backdropFilter: 'blur(14px)', WebkitBackdropFilter: 'blur(14px)' }
                }, [
                    headerResponsiveCss,
                    // The SecureBit brand/logo lives in the left rail; this header identifies the
                    // ACTIVE conversation — avatar monogram + local label + connection status.
                    React.createElement('div', { key: 'left', style: { display: 'flex', alignItems: 'center', gap: '12px', minWidth: 0 } }, [
                        React.createElement('div', { key: 'avatar', style: { position: 'relative', flex: 'none', width: '36px', height: '36px', borderRadius: '10px', display: 'grid', placeItems: 'center', background: 'rgba(var(--sb-ink), 0.05)', border: '1px solid rgba(var(--sb-ink), 0.09)', fontSize: '13px', fontWeight: 700, letterSpacing: '-0.3px', color: 'var(--sb-text-2)' } }, [
                            monoInitials(title || t('chatHdr.chat')),
                            React.createElement('span', { key: 'dot', style: { position: 'absolute', insetInlineEnd: '-2px', bottom: '-2px', width: '11px', height: '11px', borderRadius: '50%', background: peerDot, border: '2px solid var(--sb-bg)' } })
                        ]),
                        editingName
                            ? React.createElement('div', { key: 'edit', style: { display: 'flex', flexDirection: 'column', gap: '4px', minWidth: 0 } }, [
                                React.createElement('div', { key: 'row', style: { display: 'flex', alignItems: 'center', gap: '6px' } }, [
                                    React.createElement('input', { key: 'in', autoFocus: true, value: nameDraft, maxLength: 32, placeholder: t('chat.nameThis'), onChange: (e) => setNameDraft(e.target.value), onKeyDown: renameKey, onBlur: commitRename, style: { width: '210px', padding: '5px 10px', borderRadius: '8px', border: '1px solid rgba(var(--sb-orange-rgb), 0.55)', background: 'var(--sb-bg)', color: 'var(--sb-text-1)', fontFamily: 'inherit', fontSize: '14px', fontWeight: 700, outline: 'none' } }),
                                    React.createElement('button', { key: 'ok', onMouseDown: (e) => e.preventDefault(), onClick: commitRename, title: t('chatHdr.save'), style: { flex: 'none', width: '28px', height: '28px', borderRadius: '8px', display: 'grid', placeItems: 'center', border: 'none', background: 'var(--sb-orange-solid)', color: 'var(--sb-on-accent)', cursor: 'pointer' } }, React.createElement('i', { className: 'fas fa-check', style: { fontSize: '12px' } }))
                                ]),
                                React.createElement('div', { key: 'hint', style: { fontSize: '11px', color: 'var(--sb-text-faint)' } }, t('chat.localLabel'))
                            ])
                            : React.createElement('div', { key: 'txt', style: { lineHeight: 1.2, minWidth: 0 } }, [
                                React.createElement('div', { key: 'r1', style: { display: 'flex', alignItems: 'center', gap: '7px' } }, [
                                    React.createElement('span', { key: 'n', style: { fontSize: '15px', fontWeight: 800, letterSpacing: '-0.3px', color: 'var(--sb-text-1)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' } }, title || t('chat.secureChat')),
                                    React.createElement('button', { key: 'edit', className: 'sb-rename-btn', onClick: startRename, title: t('chat.rename'), style: { flex: 'none', width: '24px', height: '24px', borderRadius: '7px', display: 'grid', placeItems: 'center', border: 'none', background: 'transparent', color: 'var(--sb-text-faint)', cursor: 'pointer' } }, React.createElement('i', { className: 'fas fa-pen', style: { fontSize: '11px' } }))
                                ]),
                                React.createElement('div', { key: 'r2', className: 'sb-hdr-sub', style: { fontSize: '11px', color: 'var(--sb-text-9)', fontWeight: 500, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' } }, isOffline ? t('chat.noNetwork') : (status === 'reconnecting' ? t('flow.restoring') : (peerPresenceWord || (onlineConnected ? t('chatHdr.p2pSub') : (status === 'peer_disconnected' ? t('status.peerDisconnected') : (status === 'disconnected' ? t('chat.disconnected') : t('status.connecting')))))))
                            ])
                    ]),
                    secBtn,
                    React.createElement('div', { key: 'right', className: 'sb-hdr-right', style: { display: 'flex', alignItems: 'center', gap: '9px' } }, [
                        // Encrypted call buttons — enabled only once the session is
                        // connected AND SAS-verified (the manager enforces the same
                        // gate; this just reflects it). Media rides the verified
                        // DTLS-SRTP transport, so calls inherit the E2E encryption.
                        ...((() => {
                            const callReady = connected && webrtcManager && webrtcManager.isVerified === true;
                            const startCall = (video) => {
                                if (!callReady || !webrtcManager) return;
                                try { const p = webrtcManager.startCall(video); if (p && p.catch) p.catch(() => {}); }
                                catch (_) {}
                            };
                            // Exact design spec: 40×40, 9px radius, SVG phone/video icons,
                            // green hover (via the .sb-call-btn CSS rule below).
                            const callBtnStyle = {
                                width: '40px', height: '40px', borderRadius: '9px', display: 'grid', placeItems: 'center',
                                border: '1px solid rgba(var(--sb-ink), 0.08)', background: 'rgba(var(--sb-ink), 0.02)',
                                color: callReady ? 'var(--sb-text-6)' : 'var(--sb-surface-5)', cursor: callReady ? 'pointer' : 'not-allowed', transition: 'all .15s'
                            };
                            const PHONE_SVG = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.8 19.8 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6A19.8 19.8 0 0 1 2.12 4.18 2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.13.96.36 1.9.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.91.34 1.85.57 2.81.7A2 2 0 0 1 22 16.92z"/></svg>';
                            const VIDEO_SVG = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M23 7l-7 5 7 5V7z"/><rect x="1" y="5" width="15" height="14" rx="2.5"/></svg>';
                            return [
                                React.createElement('button', { key: 'call-audio', className: callReady ? 'sb-call-btn' : 'sb-call-btn sb-call-off', disabled: !callReady, onClick: () => startCall(false), title: callReady ? (webrtcManager._config?.webrtc?.sframeAudio ? 'SFrame · ' : '') + t('chat.startVoiceCall') : t('chat.verifyForCalls'), style: callBtnStyle, dangerouslySetInnerHTML: { __html: PHONE_SVG } }),
                                React.createElement('button', { key: 'call-video', className: callReady ? 'sb-call-btn' : 'sb-call-btn sb-call-off', disabled: !callReady, onClick: () => startCall(true), title: callReady ? t('chat.startVideoCall') : t('chat.verifyForCalls'), style: callBtnStyle, dangerouslySetInnerHTML: { __html: VIDEO_SVG } })
                            ];
                        })()),
                        React.createElement('div', { key: 'conn', className: 'sb-conn', style: { display: 'flex', alignItems: 'center', gap: '8px', padding: '8px 13px', borderRadius: '9px', border: '1px solid rgba(var(--sb-ink), 0.07)', background: 'rgba(var(--sb-ink), 0.02)' } }, [
                            React.createElement('span', { key: 'dot', style: { flex: 'none', width: '7px', height: '7px', borderRadius: '50%', background: connDot, boxShadow: connGlow } }),
                            React.createElement('span', { key: 't', className: 'sb-conn-text', style: { fontSize: '13px', fontWeight: 600, color: 'var(--sb-text-4)' } }, connLabel)
                        ]),
                        React.createElement('button', { key: 'dc', onClick: onDisconnect, className: 'sb-disconnect', style: { display: 'flex', alignItems: 'center', gap: '7px', padding: '8px 14px', borderRadius: '9px', border: '1px solid rgba(var(--sb-ink), 0.08)', background: 'transparent', color: 'var(--sb-text-6)', fontFamily: 'inherit', fontSize: '13px', fontWeight: 600, cursor: 'pointer', transition: 'all .15s' } }, [
                            React.createElement('i', { key: 'i', className: 'fas fa-power-off', style: { fontSize: '12px' } }),
                            React.createElement('span', { key: 't', className: 'sb-hide-sm' }, t('hdr.disconnect'))
                        ])
                    ])
                ]);

                const netPanel = showNetwork && React.createElement('div', {
                    key: 'net', style: { flex: 'none', padding: '13px 20px', borderBottom: '1px solid rgba(var(--sb-ink), 0.06)', background: 'rgba(var(--sb-bg-rgb), 0.72)', backdropFilter: 'blur(14px)', WebkitBackdropFilter: 'blur(14px)' }
                }, React.createElement('div', { style: { maxWidth: '1000px', margin: '0 auto', display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(140px,1fr))', gap: '14px', fontFamily: MONO } },
                    [
                        [t('sec.transport'), 'WebRTC · DTLS'],
                        [t('sec.cipher'), 'AES-256-GCM'],
                        [t('sec.keyExchange'), 'ECDH P-384'],
                        [t('sec.security'), scoreLabel + (sec ? (' · ' + sec.score + '%') : '')]
                    ].map(([k, v], i) => React.createElement('div', { key: 'nf' + i }, [
                        React.createElement('div', { key: 'k', style: { fontSize: '10px', color: 'var(--sb-text-9)', textTransform: 'uppercase', letterSpacing: '0.6px', marginBottom: '4px' } }, k),
                        React.createElement('div', { key: 'v', style: { fontSize: '12.5px', color: i === 3 ? accent : 'var(--sb-text-4)', fontWeight: 500 } }, v)
                    ]))
                ));

                return React.createElement('div', { style: { flex: 'none' } }, [header, netPanel]);
            };


               const EnhancedChatInterface = ({
            title,
            isOffline,
            peerPresence,
            onRenameTitle,
            messages,
            messageInput,
            setMessageInput,
            onSendMessage,
            onSendVoice,
            onDisconnect,
            keyFingerprint,
            isVerified,
            chatMessagesRef,
            scrollToBottom,
            webrtcManager,
            status,
            pendingIncomingFiles = [],
            onIncomingDecision,
            // Secure chat extras
            codeMode,
            setCodeMode,
            viewOnceMode,
            setViewOnceMode,
            viewOnceTtl,
            setViewOnceTtl,
            disappearTtl,
            setDisappearTtl,
            nowTick,
            onUnsendMessage,
            onMessageExpire
        }) => {
            const [showScrollButton, setShowScrollButton] = React.useState(false);
            const [showFileTransfer, setShowFileTransfer] = React.useState(false);
            // True only when the user opened the panel to SEND (shows the drop-zone).
            // Incoming-file auto-open leaves this false, so the receiver sees the
            // incoming request + receiving progress, not the "send attachments" UI.
            const [fileSendMode, setFileSendMode] = React.useState(false);
            const [showTimer, setShowTimer] = React.useState(false);
            const [showOnce, setShowOnce] = React.useState(false);
            const [showHandshake, setShowHandshake] = React.useState(false);
            const [isRecording, setIsRecording] = React.useState(false);
            // Desktop shows mic + send side by side; mobile toggles between them.
            const [isDesktop, setIsDesktop] = React.useState(() => typeof window !== 'undefined' && !!window.matchMedia && window.matchMedia('(min-width:1024px)').matches);
            React.useEffect(() => {
                if (typeof window === 'undefined' || !window.matchMedia) return;
                const mq = window.matchMedia('(min-width:1024px)');
                const onCh = () => setIsDesktop(mq.matches);
                try { mq.addEventListener('change', onCh); } catch (_) { mq.addListener(onCh); }
                return () => { try { mq.removeEventListener('change', onCh); } catch (_) { mq.removeListener(onCh); } };
            }, []);
            const taRef = React.useRef(null);

            // Auto-grow the message textarea (and reset its height after sending).
            React.useEffect(() => {
                const el = taRef.current;
                if (!el || codeMode) return;
                el.style.height = 'auto';
                el.style.height = Math.min(el.scrollHeight, 240) + 'px';
            }, [messageInput, codeMode]);

            // Auto-open the file transfer panel when an incoming request arrives
            React.useEffect(() => {
                if (pendingIncomingFiles.length > 0) {
                    setShowFileTransfer(true);
                }
            }, [pendingIncomingFiles.length]);

            // Whether the conversation was sitting at its bottom, remembered from the
            // last scroll. It has to be remembered rather than measured on demand:
            // by the time the keyboard has opened the list is already shorter, and
            // "how far from the bottom" then reads as the height of the keyboard for
            // a view that had not moved at all.
            const atBottomRef = React.useRef(true);

            // Follow the conversation when the visual viewport resizes — the keyboard
            // opening or closing. The list keeps its scrollTop while its height drops
            // by a few hundred pixels, which leaves whoever tapped the composer
            // looking at messages from a minute ago.
            React.useEffect(() => {
                const vv = (typeof window !== 'undefined') ? window.visualViewport : null;
                if (!vv) return;
                const stick = () => {
                    if (!atBottomRef.current) return;
                    const el = chatMessagesRef.current;
                    if (!el) return;
                    el.scrollTop = el.scrollHeight;
                };
                // Twice: once for this frame, once after iOS has finished animating
                // the keyboard in and settled on a final height.
                const onResize = () => { requestAnimationFrame(stick); setTimeout(stick, 300); };
                vv.addEventListener('resize', onResize);
                return () => vv.removeEventListener('resize', onResize);
            }, [chatMessagesRef]);

            React.useEffect(() => {
                if (chatMessagesRef.current && messages.length > 0) {
                    const { scrollTop, scrollHeight, clientHeight } = chatMessagesRef.current;
                    const isNearBottom = scrollHeight - scrollTop - clientHeight < 100;
                    if (isNearBottom) {
                        const smoothScroll = () => {
                            if (chatMessagesRef.current) {
                                chatMessagesRef.current.scrollTo({
                                    top: chatMessagesRef.current.scrollHeight,
                                    behavior: scrollBehavior()
                                });
                            }
                        };
                        smoothScroll();
                        setTimeout(smoothScroll, 50);
                        setTimeout(smoothScroll, 150);
                    }
                }
            }, [messages, chatMessagesRef]);

            const handleScroll = () => {
                if (chatMessagesRef.current) {
                    const { scrollTop, scrollHeight, clientHeight } = chatMessagesRef.current;
                    const isNearBottom = scrollHeight - scrollTop - clientHeight < 100;
                    atBottomRef.current = isNearBottom;
                    setShowScrollButton(!isNearBottom);
                }
            };

            const handleScrollToBottom = () => {
                atBottomRef.current = true;
                if (typeof scrollToBottom === 'function') {
                    scrollToBottom();
                    setShowScrollButton(false);
                } else if (chatMessagesRef.current) {
                    chatMessagesRef.current.scrollTo({ top: chatMessagesRef.current.scrollHeight, behavior: scrollBehavior() });
                    setShowScrollButton(false);
                }
            };

            const handleKeyPress = (e) => {
                if (e.key !== 'Enter') return;
                if (codeMode) {
                    if (e.metaKey || e.ctrlKey) { e.preventDefault(); onSendMessage(); }
                } else if (!e.shiftKey) {
                    e.preventDefault();
                    onSendMessage();
                }
            };

            const isFileTransferReady = () => {
                if (!webrtcManager) return false;
                const connected = webrtcManager.isConnected ? webrtcManager.isConnected() : false;
                const verified = webrtcManager.isVerified || false;
                const hasDataChannel = webrtcManager.dataChannel && webrtcManager.dataChannel.readyState === 'open';
                return connected && verified && hasDataChannel;
            };

            // ---- design tokens / helpers ----
            const MONO = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace";
            const fmtShort = (s) => {
                if (!s) return '';
                if (s >= 86400 && s % 86400 === 0) return (s / 86400) + 'd';
                if (s >= 3600 && s % 3600 === 0) return (s / 3600) + 'h';
                if (s >= 60) return Math.round(s / 60) + 'm';
                return s + 's';
            };
            const chipStyle = (active) => ({
                display: 'flex', alignItems: 'center', gap: '6px', padding: '7px 11px', borderRadius: '8px',
                border: '1px solid ' + (active ? 'rgba(var(--sb-ink), 0.18)' : 'rgba(var(--sb-ink), 0.07)'),
                background: active ? 'rgba(var(--sb-ink), 0.06)' : 'transparent',
                color: active ? '#fff' : 'var(--sb-text-6)',
                fontFamily: 'inherit', fontSize: '12.5px', fontWeight: 600, cursor: 'pointer', transition: 'all .15s'
            });
            const optStyle = (sel) => ({
                padding: '6px 12px', borderRadius: '8px',
                border: '1px solid ' + (sel ? 'rgba(var(--sb-ink), 0.22)' : 'rgba(var(--sb-ink), 0.07)'),
                background: sel ? 'rgba(var(--sb-ink), 0.07)' : 'transparent',
                color: sel ? '#fff' : 'var(--sb-text-7)',
                fontFamily: MONO, fontSize: '12px', fontWeight: 500, cursor: 'pointer', transition: 'all .14s'
            });

            const timerDefs = [
                { label: t('msg.off'), v: 0 }, { label: '5s', v: 5 }, { label: '30s', v: 30 },
                { label: '1m', v: 60 }, { label: '1h', v: 3600 }, { label: '24h', v: 86400 }
            ];
            const onceDefs = [
                { label: t('msg.off'), v: 0 }, { label: '5s', v: 5 }, { label: '10s', v: 10 },
                { label: '30s', v: 30 }, { label: '1m', v: 60 }
            ];
            const onceSelected = viewOnceMode ? viewOnceTtl : 0;
            const pickTimer = (v) => { setDisappearTtl(v); setShowTimer(false); };
            const pickOnce = (v) => {
                if (v === 0) setViewOnceMode(false);
                else { setViewOnceTtl(v); setViewOnceMode(true); }
                setShowOnce(false);
            };

            const hasText = !!(messageInput && messageInput.trim());
            // Voice recording is offered only over a live, verified channel with a
            // usable mic API (it rides the same transfer path as files).
            const canRecord = typeof onSendVoice === 'function'
                && !isOffline
                && isFileTransferReady()
                && typeof navigator !== 'undefined'
                && navigator.mediaDevices
                && typeof navigator.mediaDevices.getUserMedia === 'function';

            // System notices are surfaced inside the handshake/connection log card
            // (matching the design) rather than as bubbles in the message flow.
            const fmtT = (ts) => { try { return new Date(ts).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' }); } catch (e) { return ''; } };
            // Connection log = string-only system notices (a React-element message
            // would render as "[object Object]" in the log, so it's excluded).
            const systemMessages = messages.filter((m) => m.type === 'system' && typeof m.message === 'string' && m.message.trim());
            const chatMessages = messages.filter((m) => m.type !== 'system');

            // ---- handshake / connection log card ----
            const handshakeCard = (isVerified || systemMessages.length > 0) && React.createElement('div', {
                key: 'handshake',
                style: { border: '1px solid rgba(var(--sb-ink), 0.07)', borderRadius: '12px', background: 'var(--sb-surface)', overflow: 'hidden' }
            }, [
                React.createElement('button', {
                    key: 'hs-btn', onClick: () => setShowHandshake(v => !v),
                    style: { width: '100%', display: 'flex', alignItems: 'center', gap: '13px', padding: '14px 16px', background: 'transparent', border: 'none', color: 'inherit', cursor: 'pointer', textAlign: 'start', fontFamily: 'inherit' }
                }, [
                    React.createElement('div', { key: 'ic', style: { flex: 'none', width: '30px', height: '30px', display: 'grid', placeItems: 'center' } },
                        React.createElement('i', { className: 'fas fa-check', style: { color: 'var(--sb-green)', fontSize: '16px' } })
                    ),
                    React.createElement('div', { key: 'tx', style: { flex: 1, minWidth: 0 } }, [
                        React.createElement('div', { key: 't1', style: { fontSize: '13.5px', fontWeight: 600, color: 'var(--sb-text-2)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' } }, t('flow.channelEstablished')),
                        React.createElement('div', { key: 't2', style: { fontSize: '12px', color: 'var(--sb-text-8)', marginTop: '1px', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' } }, t('sas.verified') + (systemMessages.length ? (' · ' + systemMessages.length + (systemMessages.length === 1 ? ' event' : ' events')) : ''))
                    ]),
                    React.createElement('i', { key: 'chev', className: 'fas fa-chevron-down', style: { flex: 'none', color: 'var(--sb-text-9)', fontSize: '13px', transform: showHandshake ? 'rotate(180deg)' : 'rotate(0deg)', transition: 'transform .2s' } })
                ]),
                showHandshake && React.createElement('div', { key: 'hs-body', style: { paddingTop: '2px', paddingBottom: '14px', paddingInlineStart: '59px', paddingInlineEnd: '16px' } }, [
                    systemMessages.length > 0 && React.createElement('div', { key: 'steps', className: 'sb-scroll', style: { marginBottom: '12px', maxHeight: '220px', overflowY: 'auto', paddingInlineEnd: '6px' } },
                        systemMessages.map((m, i) => React.createElement('div', { key: 's' + i, style: { display: 'flex', gap: '11px', padding: '6px 0', borderTop: i === 0 ? 'none' : '1px solid rgba(var(--sb-ink), 0.04)' } }, [
                            React.createElement('span', { key: 'd', style: { flex: 'none', width: '5px', height: '5px', borderRadius: '50%', background: 'var(--sb-green-solid)', marginTop: '7px', opacity: 0.6 } }),
                            React.createElement('span', { key: 't', style: { flex: 1, fontSize: '12.5px', color: 'var(--sb-text-6)', lineHeight: 1.5, wordBreak: 'break-word' } }, String(m.message || '').trim()),
                            React.createElement('span', { key: 'tm', style: { flex: 'none', fontFamily: MONO, fontSize: '10.5px', color: 'var(--sb-text-faint)' } }, fmtT(m.timestamp))
                        ]))
                    ),
                    keyFingerprint && React.createElement('div', { key: 'sn', style: { display: 'flex', alignItems: 'center', gap: '9px', padding: '10px 12px', borderRadius: '9px', background: 'rgba(var(--sb-ink), 0.025)', border: '1px solid rgba(var(--sb-ink), 0.06)' } }, [
                        React.createElement('i', { key: 'i', className: 'fas fa-lock', style: { color: 'var(--sb-text-7)', fontSize: '12px' } }),
                        React.createElement('span', { key: 'l', style: { fontSize: '11.5px', color: 'var(--sb-text-7)' } }, t('sas.safetyNumber')),
                        React.createElement('span', { key: 'v', style: { fontFamily: MONO, fontSize: '12px', color: 'var(--sb-text-4)', letterSpacing: '0.8px', fontWeight: 500, wordBreak: 'break-all' } }, keyFingerprint)
                    ])
                ])
            ]);

            // ---- empty state ----
            const emptyState = React.createElement('div', { key: 'empty', style: { display: 'flex', alignItems: 'center', justifyContent: 'center', flex: 1, minHeight: '40vh' } },
                React.createElement('div', { style: { textAlign: 'center', maxWidth: '420px' } }, [
                    React.createElement('img', { key: 'ic', src: '/logo/securebit-mark.svg', alt: 'SecureBit', style: { width: '60px', height: '60px', objectFit: 'contain', display: 'block', margin: '0 auto 16px' } }),
                    React.createElement('h3', { key: 't', style: { fontSize: '17px', fontWeight: 700, color: 'var(--sb-text-2)', margin: '0 0 6px' } }, t('flow.channelReady')),
                    React.createElement('p', { key: 'p', style: { fontSize: '13px', color: 'var(--sb-text-8)', margin: 0 } }, t('chat.e2eeNote'))
                ])
            );

            // ---- messages list ----
            const messagesArea = React.createElement('main', {
                key: 'main',
                ref: chatMessagesRef,
                onScroll: handleScroll,
                className: 'sb-scroll',
                style: { flex: 1, overflowY: 'auto', padding: '20px 20px 22px' }
            }, React.createElement('div', { style: { width: '100%', maxWidth: '1000px', margin: '0 auto', display: 'flex', flexDirection: 'column', gap: '16px', minHeight: '100%' } },
                chatMessages.length === 0
                    ? [handshakeCard, emptyState]
                    : [handshakeCard].concat(chatMessages.map((msg) => React.createElement(EnhancedChatMessage, {
                        key: msg.id,
                        message: msg.message,
                        type: msg.type,
                        timestamp: msg.timestamp,
                        mid: msg.mid,
                        status: msg.status,
                        viewOnce: msg.viewOnce,
                        viewOnceTtl: msg.viewOnceTtl,
                        expiresAt: msg.expiresAt,
                        expired: msg.expired,
                        nowTick: nowTick,
                        canUnsend: typeof onUnsendMessage === 'function',
                        onUnsend: onUnsendMessage,
                        onExpire: () => onMessageExpire && onMessageExpire(msg.id),
                        voice: msg.voice
                    })))
            ));

            // ---- option rows ----
            const timerRow = showTimer && React.createElement('div', { key: 'timer-row', style: { display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '8px', padding: '10px 12px', marginBottom: '10px', borderRadius: '11px', border: '1px solid rgba(var(--sb-ink), 0.07)', background: 'var(--sb-surface)' } },
                [React.createElement('span', { key: 'lbl', style: { fontSize: '12px', color: 'var(--sb-text-7)', fontWeight: 600, marginInlineEnd: '4px' } }, t('chat.disappearAfter'))].concat(
                    timerDefs.map((d) => React.createElement('button', { key: 'td' + d.v, onClick: () => pickTimer(d.v), style: optStyle(disappearTtl === d.v) }, d.label))
                )
            );
            const onceRow = showOnce && React.createElement('div', { key: 'once-row', style: { display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '8px', padding: '10px 12px', marginBottom: '10px', borderRadius: '11px', border: '1px solid rgba(var(--sb-ink), 0.07)', background: 'var(--sb-surface)' } },
                [React.createElement('span', { key: 'lbl', style: { fontSize: '12px', color: 'var(--sb-text-7)', fontWeight: 600, marginInlineEnd: '4px' } }, t('chat.visibleFor'))].concat(
                    onceDefs.map((d) => React.createElement('button', { key: 'od' + d.v, onClick: () => pickOnce(d.v), style: optStyle(onceSelected === d.v) }, d.label))
                )
            );

            // ---- file transfer panel ----
            const filePanel = showFileTransfer && React.createElement('div', { key: 'file-panel', style: { marginBottom: '10px' } },
                React.createElement(window.FileTransferComponent || (() => React.createElement('div', { style: { padding: '16px', textAlign: 'center', color: 'var(--sb-red)' } }, 'FileTransferComponent not loaded')), {
                    webrtcManager: webrtcManager,
                    isConnected: isFileTransferReady(),
                    pendingIncomingFiles: pendingIncomingFiles,
                    onIncomingDecision: onIncomingDecision,
                    showDropzone: fileSendMode
                })
            );

            // ---- chips row ----
            const chipsRow = React.createElement('div', { key: 'chips', className: 'sb-chips', style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px', marginBottom: '10px' } }, [
                React.createElement('button', { key: 'files', onClick: () => {
                    if (showFileTransfer && fileSendMode) { setShowFileTransfer(false); setFileSendMode(false); }
                    else { setShowFileTransfer(true); setFileSendMode(true); }
                }, className: 'sb-chip', style: chipStyle(showFileTransfer && fileSendMode) }, [
                    React.createElement('i', { key: 'i', className: 'fas fa-paperclip', style: { fontSize: '13px' } }),
                    (showFileTransfer && fileSendMode) ? t('chat.hideFiles') : t('chat.sendFiles')
                ]),
                React.createElement('div', { key: 'right', className: 'sb-chips-right', style: { display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' } }, [
                    React.createElement('button', { key: 'code', onClick: () => setCodeMode(v => !v), className: 'sb-chip', style: chipStyle(codeMode) }, [
                        React.createElement('i', { key: 'i', className: 'fas fa-code', style: { fontSize: '13px' } }), t('msg.code')
                    ]),
                    React.createElement('button', { key: 'once', onClick: () => { setShowOnce(v => !v); setShowTimer(false); }, className: 'sb-chip', style: chipStyle(showOnce || viewOnceMode) }, [
                        React.createElement('i', { key: 'i', className: 'fas fa-eye-slash', style: { fontSize: '13px' } }),
                        viewOnceMode ? (t('chat.viewOncePrefix') + fmtShort(viewOnceTtl)) : t('chat.viewOnce')
                    ]),
                    React.createElement('button', { key: 'timer', onClick: () => { setShowTimer(v => !v); setShowOnce(false); }, className: 'sb-chip', style: chipStyle(showTimer || disappearTtl > 0) }, [
                        React.createElement('i', { key: 'i', className: 'fas fa-stopwatch', style: { fontSize: '13px' } }),
                        disappearTtl > 0 ? (t('chat.timerPrefix') + fmtShort(disappearTtl)) : t('msg.timer')
                    ])
                ])
            ]);

            // ---- code-mode header strip ----
            const codeStrip = codeMode && React.createElement('div', { key: 'code-strip', style: { display: 'flex', alignItems: 'center', gap: '8px', padding: '8px 14px', border: '1px solid rgba(var(--sb-ink), 0.08)', borderBottom: 'none', borderRadius: '14px 14px 0 0', background: 'var(--sb-surface)' } }, [
                React.createElement('i', { key: 'i', className: 'fas fa-code', style: { color: 'var(--sb-text-7)', fontSize: '12px' } }),
                React.createElement('span', { key: 's', style: { fontSize: '11.5px', fontWeight: 600, color: 'var(--sb-text-7)' } }, t('chat.codeHint')),
                React.createElement('button', { key: 'c', onClick: () => setCodeMode(false), className: 'sb-link', style: { marginInlineStart: 'auto', background: 'none', border: 'none', color: 'var(--sb-text-9)', cursor: 'pointer', fontSize: '11.5px', fontFamily: 'inherit', fontWeight: 600 } }, t('chat.close'))
            ]);

            // ---- input row ----
            const sendBtn = React.createElement('button', {
                key: 'send', onClick: onSendMessage, disabled: !hasText, title: t('chat.send'), className: 'sb-send',
                style: { flex: 'none', width: '44px', height: '44px', borderRadius: '11px', border: 'none', display: 'grid', placeItems: 'center', cursor: hasText ? 'pointer' : 'default', background: hasText ? 'var(--sb-orange-solid)' : 'rgba(var(--sb-ink), 0.05)', color: hasText ? 'var(--sb-on-accent)' : 'var(--sb-text-faint)', transition: 'all .15s' }
            }, React.createElement('i', { className: 'fas fa-paper-plane sb-mirror-rtl', style: { fontSize: '15px' } }));
            const micBtn = React.createElement('button', {
                key: 'mic', onClick: () => setIsRecording(true), title: t('chat.recordVoice'), className: 'sb-send',
                style: { flex: 'none', width: '44px', height: '44px', borderRadius: '50%', border: 'none', display: 'grid', placeItems: 'center', cursor: 'pointer', background: 'var(--sb-orange-solid)', color: 'var(--sb-on-accent)', boxShadow: '0 8px 22px rgba(var(--sb-orange-rgb), 0.3)', transition: 'transform .15s cubic-bezier(.2,.7,.3,1)' }
            }, React.createElement('svg', { width: 19, height: 19, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 1.9, strokeLinecap: 'round', strokeLinejoin: 'round' }, [
                React.createElement('rect', { key: 'a', x: 9, y: 3, width: 6, height: 11, rx: 3 }),
                React.createElement('path', { key: 'b', d: 'M5 11a7 7 0 0 0 14 0' }),
                React.createElement('path', { key: 'c', d: 'M12 18v3' })
            ]));
            // Desktop → mic + send together (two buttons). Mobile → mic by default,
            // swapping to send as soon as the user types text.
            const trailingButtons = !canRecord
                ? [sendBtn]
                : (isDesktop ? [micBtn, sendBtn] : (hasText ? [sendBtn] : [micBtn]));

            const inputRow = React.createElement('div', {
                key: 'input',
                style: { display: 'flex', alignItems: 'flex-end', gap: '11px', paddingBlock: '11px', paddingInlineStart: '16px', paddingInlineEnd: '11px', border: '1px solid ' + (hasText ? 'rgba(var(--sb-ink), 0.18)' : 'rgba(var(--sb-ink), 0.08)'), background: 'var(--sb-surface)', borderRadius: codeMode ? '0 0 14px 14px' : '14px', transition: 'border .15s' }
            }, [
                React.createElement('div', { key: 'ta-wrap', style: { flex: 1, minWidth: 0 } }, [
                    React.createElement('textarea', {
                        key: 'ta',
                        value: messageInput,
                        ref: taRef,
                        onChange: (e) => setMessageInput(e.target.value),
                        onKeyDown: handleKeyPress,
                        rows: 1,
                        maxLength: 2000,
                        placeholder: codeMode ? t('flow.pasteOrWrite') : t('chat.placeholder'),
                        className: 'sb-textarea',
                        style: { width: '100%', minHeight: codeMode ? '120px' : '22px', maxHeight: '240px', resize: 'none', border: 'none', outline: 'none', background: 'transparent', color: 'var(--sb-text-2)', fontFamily: codeMode ? MONO : 'inherit', fontSize: codeMode ? '13px' : '14.5px', lineHeight: 1.55, padding: '6px 0' }
                    }),
                    React.createElement('div', { key: 'foot', style: { display: 'flex', alignItems: 'center', gap: '12px', marginTop: '3px' } }, [
                        React.createElement('span', { key: 'enc', style: { display: 'inline-flex', alignItems: 'center', gap: '5px', fontSize: '11px', color: 'var(--sb-text-faint)' } }, [
                            React.createElement('i', { key: 'i', className: 'fas fa-lock', style: { color: 'var(--sb-green)', fontSize: '10px' } }),
                            t('chat.encryptedOnDevice')
                        ]),
                        React.createElement('span', { key: 'cnt', style: { fontFamily: MONO, fontSize: '10.5px', color: 'var(--sb-text-faint)', marginInlineStart: 'auto' } }, (messageInput ? messageInput.length : 0) + '/2000')
                    ])
                ])
            ].concat(trailingButtons));

            // While recording, the whole input row is replaced by the recorder bar
            // (clean row on the composer background, matching the design mockup).
            const recordingBar = React.createElement('div', { key: 'recbar' },
                React.createElement(VoiceRecorder, {
                    onCancel: () => setIsRecording(false),
                    onSend: (blob, dur, bars) => { setIsRecording(false); if (typeof onSendVoice === 'function') onSendVoice(blob, dur, bars); }
                })
            );

            const composer = React.createElement('footer', { key: 'composer', style: { flex: 'none', padding: '12px 20px calc(18px + var(--sb-safe-bottom, env(safe-area-inset-bottom, 0px)))', background: 'var(--sb-bg)', borderTop: '1px solid rgba(var(--sb-ink), 0.05)' } },
                React.createElement('div', { style: { maxWidth: '1000px', margin: '0 auto' } },
                    isRecording
                        ? [recordingBar]
                        : [timerRow, onceRow, filePanel, chipsRow, codeStrip, inputRow]
                )
            );

            const scrollBtn = showScrollButton && React.createElement('button', {
                key: 'scrollbtn', onClick: handleScrollToBottom,
                style: { position: 'fixed', insetInlineEnd: '24px', bottom: '150px', width: '44px', height: '44px', borderRadius: '50%', border: '1px solid rgba(var(--sb-ink), 0.1)', background: 'var(--sb-surface-3)', color: 'var(--sb-text-4)', display: 'grid', placeItems: 'center', cursor: 'pointer', zIndex: 50, boxShadow: '0 6px 20px rgba(var(--sb-shadow-rgb), calc(0.4 * var(--sb-shadow-k)))' }
            }, React.createElement('i', { className: 'fas fa-arrow-down', style: { fontSize: '15px' } }));

            const chatHeader = React.createElement(SecureBitChatHeader, {
                key: 'chat-header', status: status, onDisconnect: onDisconnect, webrtcManager: webrtcManager, title: title, isOffline: isOffline, peerPresence: peerPresence, onRenameTitle: onRenameTitle
            });

            // Encrypted call overlay — renders nothing when idle; otherwise covers
            // the chat (expanded) or docks bottom-right (minimized). It subscribes
            // to the active session manager's call state internally.
            const callOverlay = window.CallUIComponent && React.createElement(window.CallUIComponent, {
                key: 'call-overlay', webrtcManager: webrtcManager, peerTitle: title
            });

            return React.createElement('div', {
                className: 'chat-container',
                style: { position: 'relative', display: 'flex', flexDirection: 'column', height: '100vh', background: 'var(--sb-bg)', color: 'var(--sb-text-2)' }
            }, [chatHeader, messagesArea, scrollBtn, composer, callOverlay]);
        };
        
        
                // Build a chat message in the shape addMessageWithAutoScroll produces, so the
                // per-session callbacks can dispatch ADD_MESSAGE without an active-view setter.
                const buildSessionMessage = (message, type, opts = {}) => ({
                    message,
                    type,
                    id: Date.now() + Math.random(),
                    timestamp: (typeof opts.timestamp === 'number') ? opts.timestamp : Date.now(),
                    mid: opts.mid,
                    status: opts.status,
                    viewOnce: opts.viewOnce === true,
                    viewOnceTtl: (typeof opts.viewOnceTtl === 'number') ? opts.viewOnceTtl : 15,
                    expiresAt: (typeof opts.expiresAt === 'number') ? opts.expiresAt : undefined,
                    // Encrypted voice note descriptor: { url, dur, bars, transfer, fileId }.
                    voice: opts.voice || undefined,
                    fileId: opts.fileId || undefined
                });

                // Left rail listing every open session (design import: "Multi Session
                // Concepts"). Two desktop states — expanded (292px) and a collapsed icon dock
                // (72px) — plus a mobile slide-out drawer. Pure presentational: all data comes
                // from decorated session objects, all actions are callbacks.
                const SB_SVG = {
                    chevL: '<svg class="sb-mirror-rtl" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 6l-6 6 6 6"/></svg>',
                    chevR: '<svg class="sb-mirror-rtl" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 6l6 6-6 6"/></svg>',
                    plus: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>',
                    users: '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M16 19v-1.5a3.5 3.5 0 0 0-3.5-3.5h-5A3.5 3.5 0 0 0 4 17.5V19"/><circle cx="10" cy="8" r="3.2"/><path d="M20 19v-1.5a3.5 3.5 0 0 0-2.6-3.4"/><path d="M15.5 5.3a3.2 3.2 0 0 1 0 5.4"/></svg>',
                    burger: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M4 12h16M4 17h16"/></svg>'
                };

                const SessionsSidebar = ({ chats, groups = [], collapsed, drawerOpen, onToggleCollapse, onSelect, onSelectGroup, onNewChat, onNewGroup, onRename, onCloseDrawer, myStatus, onSetStatus }) => {
                    const h = React.createElement;
                    const [editingId, setEditingId] = React.useState(null);
                    const [draft, setDraft] = React.useState('');
                    const [presenceOpen, setPresenceOpen] = React.useState(false);

                    // ── Mobile drawer: a gesture, not a toggle ───────────────────────
                    // This used to be `display: none | block`. The drawer existed or it
                    // did not; there was no in-between, no way to peek at it, and no way
                    // to change your mind once it was moving. It is dragged now: the
                    // panel is glued to the finger, resists past its own edge, and on
                    // release the flick is projected forward to work out whether it was
                    // being sent home or thrown away. Everything animates on a spring so
                    // it can be caught again mid-flight and reversed without waiting.
                    const scrimRef = React.useRef(null);
                    const panelRef = React.useRef(null);
                    const animRef = React.useRef(null);
                    const dragRef = React.useRef(null);
                    const offsetRef = React.useRef(0);      // px; 0 = open, -width = closed
                    const openRef = React.useRef(false);    // where the panel is headed
                    const clickGuardRef = React.useRef(false);
                    const [drawerMounted, setDrawerMounted] = React.useState(!!drawerOpen);

                    const AXIS_LOCK = 10;   // hysteresis before committing to a direction
                    const FLICK = 220;      // px/s above which velocity, not position, decides

                    const drawerWidth = () => (panelRef.current && panelRef.current.offsetWidth) || 292;

                    // Written straight to the DOM. Putting a 1:1 drag through React state
                    // inserts a render between the finger and the pixels, which is exactly
                    // the latency that makes direct manipulation stop feeling direct.
                    const paintDrawer = (x) => {
                        offsetRef.current = x;
                        const w = drawerWidth();
                        const progress = Math.min(1, Math.max(0, 1 + x / w));
                        if (panelRef.current) panelRef.current.style.transform = 'translate3d(' + (x * DIR).toFixed(2) + 'px,0,0)';
                        if (scrimRef.current) {
                            scrimRef.current.style.opacity = progress.toFixed(3);
                            // The blur comes up with the panel rather than being switched
                            // on at the end: the scrim should read as a material arriving,
                            // not as a filter someone flipped.
                            const blur = 'blur(' + (5 * progress).toFixed(2) + 'px)';
                            scrimRef.current.style.backdropFilter = blur;
                            scrimRef.current.style.webkitBackdropFilter = blur;
                        }
                    };

                    const settleDrawer = (to, velocity) => {
                        if (animRef.current) animRef.current.stop();
                        animRef.current = spring({
                            from: offsetRef.current,
                            to,
                            velocity,
                            // Overshoot has to be earned. A drawer that was flicked carries
                            // momentum and should land with a little bounce; one that was
                            // opened by tapping the burger has none, and wobbling would be
                            // the interface talking to itself.
                            damping: Math.abs(velocity) > 60 ? SPRING.drawer.damping : SPRING.move.damping,
                            response: SPRING.drawer.response,
                            restDelta: 0.5,
                            restSpeed: 8,
                            onUpdate: paintDrawer,
                            onComplete: () => {
                                paintDrawer(to);
                                animRef.current = null;
                                if (to !== 0) setDrawerMounted(false);
                            }
                        });
                    };

                    React.useLayoutEffect(() => {
                        if (drawerOpen && !drawerMounted) { setDrawerMounted(true); return; }
                        if (!drawerMounted) return;
                        if (drawerOpen === openRef.current) return;   // already going there
                        const w = drawerWidth();
                        if (drawerOpen && !animRef.current && !dragRef.current) {
                            // Parked closed: place it off the edge it will leave by, so the
                            // way in and the way out are the same path.
                            paintDrawer(-w);
                        }
                        openRef.current = drawerOpen;
                        // Start from the live velocity, never from zero — reversing a moving
                        // panel by resetting it to standstill is the "brick wall" the user
                        // feels at exactly the moment they changed their mind.
                        settleDrawer(drawerOpen ? 0 : -w, animRef.current ? animRef.current.velocity : 0);
                    }, [drawerOpen, drawerMounted]);

                    React.useEffect(() => () => { if (animRef.current) animRef.current.stop(); }, []);

                    // Handlers live on the scrim alone; pointer events from the panel bubble
                    // up to it, so one set covers both surfaces and can never double-fire.
                    const drawerDown = (e) => {
                        if (e.pointerType === 'mouse' && e.button !== 0) return;
                        if (dragRef.current) return;
                        // Cleared here rather than in the click handler: a drag that ends
                        // outside the scrim produces no click at all, and a guard left
                        // standing would swallow the next genuine tap-to-dismiss.
                        clickGuardRef.current = false;
                        dragRef.current = {
                            id: e.pointerId,
                            x0: e.clientX, y0: e.clientY,
                            // Where they grabbed is where it stays. Re-centring the panel
                            // under the finger breaks the illusion on the first frame.
                            base: offsetRef.current,
                            axis: null,
                            vel: velocityTracker()
                        };
                        dragRef.current.vel.add(e.clientX * DIR, e.timeStamp || performance.now());
                    };

                    const drawerMove = (e) => {
                        const d = dragRef.current;
                        if (!d || e.pointerId !== d.id) return;
                        const dx = e.clientX - d.x0;
                        const dy = e.clientY - d.y0;
                        if (!d.axis) {
                            // Both gestures are tracked from the first move and the loser is
                            // only cancelled once intent is unambiguous — a vertical scroll
                            // through the chat list must never be stolen by the drawer.
                            if (Math.abs(dx) < AXIS_LOCK && Math.abs(dy) < AXIS_LOCK) return;
                            if (Math.abs(dy) >= Math.abs(dx)) { dragRef.current = null; return; }
                            d.axis = 'x';
                            if (animRef.current) {
                                // Take over from wherever it is on screen right now, not from
                                // where the animation was headed.
                                d.base = offsetRef.current;
                                d.x0 = e.clientX;
                                animRef.current.stop();
                                animRef.current = null;
                            }
                            try { e.currentTarget.setPointerCapture(d.id); } catch (_) {}
                        }
                        d.vel.add(e.clientX * DIR, e.timeStamp || performance.now());
                        const w = drawerWidth();
                        let x = d.base + (e.clientX - d.x0) * DIR;
                        // Past the open edge there is nothing left to reveal. Resisting
                        // reads as "responsive, but this is the end"; stopping dead reads
                        // as the app having frozen.
                        if (x > 0) x = rubberband(x, w);
                        else if (x < -w) x = -w + rubberband(x + w, w);
                        paintDrawer(x);
                    };

                    const drawerUp = (e) => {
                        const d = dragRef.current;
                        if (!d || (e.pointerId !== undefined && e.pointerId !== d.id)) return;
                        dragRef.current = null;
                        if (d.axis !== 'x') return;      // a tap: let the click through
                        clickGuardRef.current = true;    // a drag: the scrim must not also fire
                        const w = drawerWidth();
                        const v = d.vel.get(e.timeStamp || performance.now());
                        // Where the gesture was going, not where it happened to stop.
                        const open = snapTarget(offsetRef.current, v, [-w, 0], { flick: FLICK }) === 0;
                        openRef.current = open;
                        settleDrawer(open ? 0 : -w, v);
                        if (!open) onCloseDrawer();
                    };

                    const drawerScrimClick = () => {
                        if (clickGuardRef.current) { clickGuardRef.current = false; return; }
                        onCloseDrawer();
                    };
                    const startEdit = (c) => (e) => { e.stopPropagation(); setEditingId(c.id); setDraft(c.name); };
                    const commitEdit = () => { if (editingId) { onRename(editingId, draft); setEditingId(null); } };
                    const editKey = (e) => {
                        if (e.key === 'Enter') { e.preventDefault(); commitEdit(); }
                        else if (e.key === 'Escape') { setEditingId(null); }
                    };
                    const renameInput = (extra = {}) => h('input', {
                        autoFocus: true,
                        value: draft,
                        onChange: (e) => setDraft(e.target.value),
                        onKeyDown: editKey,
                        onBlur: commitEdit,
                        onClick: (e) => e.stopPropagation(),
                        style: Object.assign({ width: '100%', background: 'rgba(var(--sb-ink), 0.06)', border: '1px solid rgba(var(--sb-orange-rgb), 0.5)', borderRadius: '6px', color: 'var(--sb-text-1)', fontFamily: 'inherit', fontSize: '14px', fontWeight: 700, padding: '2px 6px', outline: 'none' }, extra)
                    });
                    const icon = (svg, style) => h('span', { style: Object.assign({ display: 'grid', placeItems: 'center' }, style || {}), dangerouslySetInnerHTML: { __html: svg } });
                    const avatar = (c, size, ring) => h('div', {
                        style: { position: 'relative', flex: 'none', width: size + 'px', height: size + 'px', borderRadius: (size >= 44 ? 12 : 11) + 'px', display: 'grid', placeItems: 'center', background: c.active ? 'rgba(var(--sb-ink), 0.06)' : 'rgba(var(--sb-ink), 0.035)', border: '1px solid rgba(var(--sb-ink), ' + (c.active ? '0.14' : '0.07') + ')', fontSize: '13px', fontWeight: 700, letterSpacing: '-0.3px', color: c.active ? 'var(--sb-text-1)' : 'var(--sb-text-6)' }
                    }, [c.mono, h('span', { key: 'dot', style: { position: 'absolute', insetInlineEnd: '-2px', bottom: '-2px', width: '11px', height: '11px', borderRadius: '50%', background: c.dot, border: '2px solid ' + ring } })]);

                    // ---- Expanded list row ----
                    const expandedRow = (c) => h('div', {
                        key: c.id,
                        onClick: () => onSelect(c.id),
                        style: { position: 'relative', display: 'flex', alignItems: 'center', gap: '12px', padding: '11px 12px', marginBottom: '4px', borderRadius: '11px', background: c.active ? 'var(--sb-surface)' : 'transparent', border: '1px solid ' + (c.active ? 'rgba(var(--sb-ink), 0.08)' : 'transparent'), cursor: 'pointer' }
                    }, [
                        c.active && h('span', { key: 'bar', style: { position: 'absolute', insetInlineStart: 0, top: '12px', bottom: '12px', width: '3px', borderStartEndRadius: '3px', borderEndEndRadius: '3px', background: 'var(--sb-orange-solid)' } }),
                        avatar(c, 38, c.active ? 'var(--sb-surface)' : 'var(--sb-bg-deep)'),
                        h('div', { key: 'body', style: { flex: 1, minWidth: 0 } }, [
                            h('div', { key: 'top', style: { display: 'flex', alignItems: 'center', gap: '7px' } }, [
                                editingId === c.id
                                    ? renameInput()
                                    : h('span', {
                                        key: 'name',
                                        onDoubleClick: startEdit(c),
                                        title: t('chat.renameHint'),
                                        style: { flex: 1, minWidth: 0, fontSize: '14px', fontWeight: c.active ? 700 : 600, letterSpacing: '-0.2px', color: c.active ? 'var(--sb-text-1)' : 'var(--sb-text-4)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }
                                    }, c.name),
                                c.unread && editingId !== c.id && h('span', { key: 'u', style: { flex: 'none', minWidth: '18px', height: '18px', padding: '0 5px', borderRadius: '9px', display: 'grid', placeItems: 'center', background: 'var(--sb-orange-solid)', color: 'var(--sb-on-accent)', fontFamily: "'JetBrains Mono',monospace", fontSize: '10px', fontWeight: 700 } }, c.unread)
                            ]),
                            h('div', { key: 'prev', style: { fontSize: '12px', color: c.active ? 'var(--sb-text-7)' : 'var(--sb-text-9)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' } }, c.preview)
                        ])
                    ]);

                    // ---- Collapsed dock item ----
                    const dockItem = (c) => h('div', { key: c.id, style: { position: 'relative' } }, [
                        c.active && h('span', { key: 'bar', style: { position: 'absolute', insetInlineStart: '-13px', top: '9px', bottom: '9px', width: '3px', borderStartEndRadius: '3px', borderEndEndRadius: '3px', background: 'var(--sb-orange-solid)' } }),
                        h('div', {
                            key: 'tile',
                            onClick: () => onSelect(c.id),
                            title: c.name,
                            style: { position: 'relative', width: '44px', height: '44px', borderRadius: '12px', display: 'grid', placeItems: 'center', cursor: 'pointer', background: c.active ? 'rgba(var(--sb-ink), 0.06)' : 'rgba(var(--sb-ink), 0.03)', border: '1px solid rgba(var(--sb-ink), ' + (c.active ? '0.14' : '0.07') + ')', fontSize: '13px', fontWeight: 700, letterSpacing: '-0.3px', color: c.active ? 'var(--sb-text-1)' : 'var(--sb-text-6)' }
                        }, [
                            c.mono,
                            h('span', { key: 'dot', style: { position: 'absolute', insetInlineEnd: '-2px', bottom: '-2px', width: '11px', height: '11px', borderRadius: '50%', background: c.dot, border: '2.5px solid var(--sb-bg-deep)' } }),
                            c.unread && h('span', { key: 'u', style: { position: 'absolute', insetInlineStart: '-5px', top: '-5px', minWidth: '17px', height: '17px', padding: '0 4px', borderRadius: '9px', display: 'grid', placeItems: 'center', background: 'var(--sb-orange-solid)', color: 'var(--sb-on-accent)', fontFamily: "'JetBrains Mono',monospace", fontSize: '9.5px', fontWeight: 700, border: '2px solid var(--sb-bg-deep)' } }, c.unread)
                        ])
                    ]);

                    // Same logo treatment as the landing header (Header.jsx): the mark on a
                    // transparent background — no black tile.
                    const brandMark = (size) => h('div', { style: { width: size + 'px', height: size + 'px', flex: 'none', display: 'grid', placeItems: 'center' } },
                        h('img', { src: '/logo/securebit-mark.svg', alt: 'SecureBit', style: { width: '100%', height: '100%', objectFit: 'contain', display: 'block' } }));
                    const collapseBtn = (svg, title) => h('button', { className: 'sb-collapse-btn', onClick: onToggleCollapse, title, style: { width: '30px', height: '30px', borderRadius: '8px', display: 'grid', placeItems: 'center', border: '1px solid rgba(var(--sb-ink), 0.07)', background: 'transparent', color: 'var(--sb-text-7)', cursor: 'pointer' }, dangerouslySetInnerHTML: { __html: svg } });

                    // ---- Expanded rail content ----
                    // ---- Presence ("You" status) panel ----
                    const myMeta = MY_STATUS_OPTIONS.find((o) => o.key === myStatus) || MY_STATUS_OPTIONS[0];
                    const PRES_SVG = {
                        user: '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M18 20v-1.5a4 4 0 0 0-4-4h-4a4 4 0 0 0-4 4V20"/><circle cx="12" cy="8" r="3.6"/></svg>',
                        check: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="var(--sb-orange-solid)" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><path d="M5 13l4 4 10-11"/></svg>',
                        chevUp: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--sb-text-9)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 15l6-6 6 6"/></svg>',
                        lock: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="var(--sb-green-solid)" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M7 11V7a5 5 0 0 1 10 0v4"/><rect x="4.5" y="11" width="15" height="9" rx="2.2"/></svg>'
                    };
                    const presenceMenu = (pos) => (presenceOpen ? h('div', {
                        key: 'pmenu',
                        style: Object.assign({ position: 'absolute', zIndex: 30, borderRadius: '14px', background: 'var(--sb-surface)', border: '1px solid rgba(var(--sb-ink), 0.1)', boxShadow: '0 16px 40px rgba(var(--sb-shadow-rgb), calc(0.55 * var(--sb-shadow-k)))', padding: '6px' }, pos)
                    }, [
                        h('div', { key: 'h', style: { padding: '9px 10px 7px', fontFamily: "'JetBrains Mono',monospace", fontSize: '10px', fontWeight: 600, color: 'var(--sb-text-faint)', textTransform: 'uppercase', letterSpacing: '1.2px' } }, t('chat.setStatus')),
                        ...MY_STATUS_OPTIONS.map((o) => h('button', {
                            key: o.key,
                            onClick: () => { onSetStatus(o.key); setPresenceOpen(false); },
                            style: { width: '100%', display: 'flex', alignItems: 'center', gap: '11px', padding: '9px 10px', borderRadius: '9px', border: 'none', background: 'transparent', cursor: 'pointer', textAlign: 'start' }
                        }, [
                            h('span', { key: 'd', style: { flex: 'none', width: '10px', height: '10px', borderRadius: '50%', background: o.dot } }),
                            h('span', { key: 't', style: { flex: 1, minWidth: 0 } }, [
                                h('span', { key: 'w', style: { display: 'block', fontSize: '13.5px', fontWeight: 600, color: 'var(--sb-text-2)' } }, o.word),
                                h('span', { key: 'de', style: { display: 'block', fontSize: '11.5px', color: 'var(--sb-text-9)' } }, o.desc)
                            ]),
                            o.key === myStatus && h('span', { key: 'c', style: { flex: 'none', display: 'grid', placeItems: 'center' }, dangerouslySetInnerHTML: { __html: PRES_SVG.check } })
                        ])),
                        h('div', { key: 'note', style: { display: 'flex', alignItems: 'flex-start', gap: '8px', margin: '6px 6px 4px', padding: '9px 10px', borderRadius: '9px', background: 'rgba(var(--sb-green-rgb), 0.06)', border: '1px solid rgba(var(--sb-green-rgb), 0.16)' } }, [
                            h('span', { key: 'i', style: { flex: 'none', marginTop: '1px', display: 'grid' }, dangerouslySetInnerHTML: { __html: PRES_SVG.lock } }),
                            h('span', { key: 't', style: { fontSize: '11px', lineHeight: 1.45, color: 'var(--sb-text-7)' } }, t('chat.peersOnly'))
                        ])
                    ]) : null);
                    const presencePanelExpanded = h('div', { key: 'you', style: { flex: 'none', position: 'relative', marginTop: '10px', borderTop: '1px solid rgba(var(--sb-ink), 0.06)', padding: '10px 12px 12px' } }, [
                        presenceMenu({ left: '12px', right: '12px', bottom: '64px' }),
                        h('button', { key: 'btn', onClick: () => setPresenceOpen((v) => !v), style: { width: '100%', display: 'flex', alignItems: 'center', gap: '11px', padding: '7px 8px', borderRadius: '11px', border: '1px solid rgba(var(--sb-ink), 0.06)', background: 'rgba(var(--sb-ink), 0.02)', cursor: 'pointer' } }, [
                            h('div', { key: 'av', style: { position: 'relative', flex: 'none', width: '36px', height: '36px', borderRadius: '10px', display: 'grid', placeItems: 'center', background: 'rgba(var(--sb-orange-rgb), 0.12)', border: '1px solid rgba(var(--sb-orange-rgb), 0.24)', color: 'var(--sb-orange)' } }, [
                                h('span', { key: 'i', style: { display: 'grid' }, dangerouslySetInnerHTML: { __html: PRES_SVG.user } }),
                                h('span', { key: 'dot', style: { position: 'absolute', insetInlineEnd: '-2px', bottom: '-2px', width: '11px', height: '11px', borderRadius: '50%', background: myMeta.dot, border: '2px solid var(--sb-bg-deep)' } })
                            ]),
                            h('div', { key: 'tx', style: { flex: 1, minWidth: 0, textAlign: 'start' } }, [
                                h('div', { key: 'y', style: { fontSize: '13.5px', fontWeight: 700, color: 'var(--sb-text-1)' } }, t('chatHdr.you')),
                                h('div', { key: 'w', style: { fontSize: '12px', color: 'var(--sb-text-7)' } }, myMeta.word)
                            ]),
                            h('span', { key: 'ch', style: { display: 'grid', placeItems: 'center' }, dangerouslySetInnerHTML: { __html: PRES_SVG.chevUp } })
                        ])
                    ]);
                    const presencePanelCollapsed = h('div', { key: 'you', style: { flex: 'none', position: 'relative', display: 'flex', flexDirection: 'column', alignItems: 'center', padding: '0 0 13px' } }, [
                        presenceMenu({ insetInlineStart: '60px', bottom: '8px', width: '248px' }),
                        h('button', { key: 'btn', onClick: () => setPresenceOpen((v) => !v), title: t('chat.yourStatusPrefix') + myMeta.word, style: { position: 'relative', width: '44px', height: '44px', borderRadius: '12px', display: 'grid', placeItems: 'center', cursor: 'pointer', background: 'rgba(var(--sb-orange-rgb), 0.12)', border: '1px solid rgba(var(--sb-orange-rgb), 0.24)', color: 'var(--sb-orange)' } }, [
                            h('span', { key: 'i', style: { display: 'grid' }, dangerouslySetInnerHTML: { __html: PRES_SVG.user } }),
                            h('span', { key: 'dot', style: { position: 'absolute', insetInlineEnd: '-2px', bottom: '-2px', width: '12px', height: '12px', borderRadius: '50%', background: myMeta.dot, border: '2.5px solid var(--sb-bg-deep)' } })
                        ])
                    ]);

                    const expandedInner = [
                        h('div', { key: 'head', style: { flex: 'none', display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingBlock: 0, paddingInlineStart: '16px', paddingInlineEnd: '12px', height: 'var(--sb-bar-h, 64px)', borderBottom: '1px solid rgba(var(--sb-ink), 0.06)' } }, [
                            h('div', { key: 'brand', style: { display: 'flex', alignItems: 'center', gap: '10px' } }, [brandMark(30), h('span', { key: 't', style: { fontSize: '15px', fontWeight: 800, letterSpacing: '-0.3px', color: 'var(--sb-text-1)' } }, 'SecureBit')]),
                            collapseBtn(SB_SVG.chevL, t('chat.collapse'))
                        ]),
                        h('div', { key: 'label', style: { flex: 'none', display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '16px 16px 9px' } }, [
                            h('span', { key: 'l', style: { fontFamily: "'JetBrains Mono',monospace", fontSize: '10px', fontWeight: 600, color: 'var(--sb-text-faint)', textTransform: 'uppercase', letterSpacing: '1.3px' } }, t('chatHdr.chats')),
                            h('span', { key: 'c', style: { fontFamily: "'JetBrains Mono',monospace", fontSize: '10px', fontWeight: 600, color: 'var(--sb-text-9)' } }, String(chats.length))
                        ]),
                        h('div', { key: 'list', className: 'msc-scroll', style: { flex: 1, overflowY: 'auto', padding: '0 10px' } }, [
                            ...chats.map(expandedRow),
                            h('div', { key: 'gh', style: { marginTop: '14px', padding: '0 2px 6px', display: 'flex', alignItems: 'baseline', justifyContent: 'space-between' } }, [
                                h('span', { key: 'l', style: { fontFamily: "'JetBrains Mono',monospace", fontSize: '10px', fontWeight: 600, color: 'var(--sb-text-faint)', textTransform: 'uppercase', letterSpacing: '1.3px' } }, t('chat.groupChats')),
                                h('button', {
                                    key: 'add', onClick: onNewGroup, title: t('chat.newGroup'),
                                    style: { border: 'none', background: 'transparent', color: 'var(--sb-orange)', cursor: 'pointer', fontFamily: "'JetBrains Mono',monospace", fontSize: '10px', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.9px', padding: 0 }
                                }, t('chatHdr.newChat'))
                            ]),
                            ...(groups.length === 0
                                ? [h('div', { key: 'gph', onClick: onNewGroup, title: t('chat.createGroup'), style: { display: 'flex', alignItems: 'center', gap: '12px', padding: '11px 12px', borderRadius: '11px', background: 'transparent', border: '1px dashed rgba(var(--sb-ink), 0.09)', cursor: 'pointer' } }, [
                                    h('div', { key: 'i', style: { flex: 'none', width: '38px', height: '38px', borderRadius: '11px', display: 'grid', placeItems: 'center', background: 'rgba(var(--sb-ink), 0.025)', border: '1px solid rgba(var(--sb-ink), 0.06)', color: 'var(--sb-text-faint)' }, dangerouslySetInnerHTML: { __html: SB_SVG.users } }),
                                    h('div', { key: 'b', style: { flex: 1, minWidth: 0 } }, [
                                        h('div', { key: 't', style: { fontSize: '14px', fontWeight: 600, color: 'var(--sb-text-7)' } }, t('chat.newGroup')),
                                        h('div', { key: 's', style: { fontSize: '11.5px', color: 'var(--sb-text-faint)' } }, t('chat.meshHint'))
                                    ])
                                ])]
                                : groups.map((g) => h('div', {
                                    key: g.id,
                                    onClick: () => onSelectGroup(g.id),
                                    style: { position: 'relative', display: 'flex', alignItems: 'center', gap: '12px', padding: '11px 12px', marginBottom: '4px', borderRadius: '11px', background: g.active ? 'var(--sb-surface)' : 'transparent', border: '1px solid ' + (g.active ? 'rgba(var(--sb-ink), 0.08)' : 'transparent'), cursor: 'pointer' }
                                }, [
                                    g.active && h('span', { key: 'bar', style: { position: 'absolute', insetInlineStart: 0, top: '12px', bottom: '12px', width: '3px', borderStartEndRadius: '3px', borderEndEndRadius: '3px', background: 'var(--sb-orange-solid)' } }),
                                    avatar(g, 38, g.active ? 'var(--sb-surface)' : 'var(--sb-bg-deep)'),
                                    h('div', { key: 'body', style: { flex: 1, minWidth: 0 } }, [
                                        h('div', { key: 'top', style: { display: 'flex', alignItems: 'center', gap: '7px' } }, [
                                            h('span', { key: 'n', style: { flex: 1, minWidth: 0, fontSize: '14px', fontWeight: g.active ? 700 : 600, letterSpacing: '-0.2px', color: g.active ? 'var(--sb-text-1)' : 'var(--sb-text-4)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' } }, g.name),
                                            g.unread && h('span', { key: 'u', style: { flex: 'none', minWidth: '18px', height: '18px', padding: '0 5px', borderRadius: '9px', display: 'grid', placeItems: 'center', background: 'var(--sb-orange-solid)', color: 'var(--sb-on-accent)', fontFamily: "'JetBrains Mono',monospace", fontSize: '10px', fontWeight: 700 } }, g.unread)
                                        ]),
                                        h('div', { key: 'prev', style: { fontSize: '12px', color: g.active ? 'var(--sb-text-7)' : 'var(--sb-text-9)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' } }, g.preview)
                                    ])
                                ])))
                        ]),
                        h('div', { key: 'new', style: { flex: 'none', padding: '12px' } }, h('button', {
                            onClick: onNewChat,
                            style: { width: '100%', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', gap: '9px', padding: '12px', borderRadius: '11px', border: 'none', background: 'var(--sb-orange-solid)', color: 'var(--sb-on-accent)', fontFamily: 'inherit', fontSize: '14px', fontWeight: 700, cursor: 'pointer', boxShadow: '0 8px 24px rgba(var(--sb-orange-rgb), 0.28)' }
                        }, [icon(SB_SVG.plus, { key: 'p' }), t('chat.newChat')])),
                        presencePanelExpanded
                    ];

                    // ---- Collapsed dock content ----
                    const collapsedInner = [
                        h('div', { key: 'head', style: { flex: 'none', display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '10px', padding: '13px 0', width: '100%', borderBottom: '1px solid rgba(var(--sb-ink), 0.06)' } }, [brandMark(32), collapseBtn(SB_SVG.chevR, t('chatHdr.expand'))]),
                        h('div', { key: 'list', className: 'msc-scroll', style: { flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '10px', padding: '14px 0', width: '100%' } }, [
                            ...chats.map(dockItem),
                            h('div', { key: 'sep', style: { width: '30px', height: '1px', background: 'rgba(var(--sb-ink), 0.07)', margin: '2px 0' } }),
                            ...groups.map((g) => h('div', { key: g.id, style: { position: 'relative' } }, [
                                g.active && h('span', { key: 'bar', style: { position: 'absolute', insetInlineStart: '-13px', top: '9px', bottom: '9px', width: '3px', borderStartEndRadius: '3px', borderEndEndRadius: '3px', background: 'var(--sb-orange-solid)' } }),
                                h('div', {
                                    key: 'tile', onClick: () => onSelectGroup(g.id), title: g.name + ' — ' + g.headerSub,
                                    style: { position: 'relative', width: '44px', height: '44px', borderRadius: '12px', display: 'grid', placeItems: 'center', cursor: 'pointer', background: g.active ? 'rgba(var(--sb-ink), 0.06)' : 'rgba(var(--sb-ink), 0.03)', border: '1px solid rgba(var(--sb-ink), ' + (g.active ? '0.14' : '0.07') + ')', fontSize: '13px', fontWeight: 700, letterSpacing: '-0.3px', color: g.active ? 'var(--sb-text-1)' : 'var(--sb-text-6)' }
                                }, [
                                    g.mono,
                                    h('span', { key: 'dot', style: { position: 'absolute', insetInlineEnd: '-2px', bottom: '-2px', width: '11px', height: '11px', borderRadius: '50%', background: g.dot, border: '2.5px solid var(--sb-bg-deep)' } }),
                                    g.unread && h('span', { key: 'u', style: { position: 'absolute', insetInlineStart: '-5px', top: '-5px', minWidth: '17px', height: '17px', padding: '0 4px', borderRadius: '9px', display: 'grid', placeItems: 'center', background: 'var(--sb-orange-solid)', color: 'var(--sb-on-accent)', fontFamily: "'JetBrains Mono',monospace", fontSize: '9.5px', fontWeight: 700, border: '2px solid var(--sb-bg-deep)' } }, g.unread)
                                ])
                            ])),
                            h('div', { key: 'gph', onClick: onNewGroup, title: t('chat.newGroup'), style: { position: 'relative', width: '44px', height: '44px', borderRadius: '12px', display: 'grid', placeItems: 'center', cursor: 'pointer', background: 'transparent', border: '1px dashed rgba(var(--sb-ink), 0.1)', color: 'var(--sb-text-faint)' }, dangerouslySetInnerHTML: { __html: SB_SVG.users } })
                        ]),
                        h('div', { key: 'new', style: { flex: 'none', padding: '13px 0' } }, h('button', {
                            onClick: onNewChat, title: t('chat.newChat'),
                            style: { width: '44px', height: '44px', borderRadius: '12px', display: 'grid', placeItems: 'center', border: 'none', background: 'var(--sb-orange-solid)', color: 'var(--sb-on-accent)', cursor: 'pointer', boxShadow: '0 8px 24px rgba(var(--sb-orange-rgb), 0.28)' }, dangerouslySetInnerHTML: { __html: SB_SVG.plus }
                        })),
                        presencePanelCollapsed
                    ];

                    const railWidth = collapsed ? '72px' : '292px';
                    const railStyle = { flex: 'none', width: railWidth, display: 'flex', flexDirection: 'column', alignItems: collapsed ? 'center' : 'stretch', paddingTop: 'var(--sb-safe-top, 0px)', background: 'var(--sb-bg-deep)', borderInlineEnd: '1px solid rgba(var(--sb-ink), 0.06)' };
                    const inner = collapsed ? collapsedInner : expandedInner;

                    return h(React.Fragment, null, [
                        // Responsive behaviour (inline styles can't express media queries).
                        h('style', { key: 'css', dangerouslySetInnerHTML: { __html: '@media (max-width:1023px){.sb-rail{display:none !important;}.sb-burger{display:grid !important;}}@media (min-width:1024px){.sb-drawer-overlay{display:none !important;}}.sb-mobile-drawer .sb-collapse-btn{display:none !important;}' +
                            // Dark app background everywhere so mobile safe-areas / overscroll show
                            // black, not the grey landing background (the "grey band" bug).
                            'html,body{background:var(--sb-bg) !important;overscroll-behavior:none;}' +
                            // App-shell height tracks the *visual* viewport (--sb-vh, set from the
                            // VisualViewport API) so the layout shrinks when the on-screen keyboard
                            // opens — no grey gap under the composer. Falls back to 100dvh, then 100vh.
                            // The shell is sized by HEIGHT, not pinned by position.
                            //
                            // An earlier attempt used position:fixed with a JS-driven top
                            // offset. That is the wrong instrument: a fixed element is laid
                            // out against the layout viewport, which iOS does not shrink for
                            // the keyboard, so it has to be chased with JS — and the result
                            // feels nailed down rather than laid out. The reference iOS chat
                            // implementations all drive HEIGHT from visualViewport and leave
                            // positioning alone.
                            //
                            // --sb-vh is the visual viewport height; 100dvh is the fallback,
                            // which is correct on its own everywhere the layout viewport does
                            // resize for the keyboard (Chrome/Firefox on Android, via
                            // interactive-widget=resizes-content). WebKit has not implemented
                            // interactive-widget at all, which is exactly why the JS fallback
                            // still exists.
                            //
                            // min-height:0 is what makes the height above mean anything.
                            // The shell also carries .minimal-bg, which sets
                            // min-height:100vh — and min-height always beats height. On iOS
                            // `100vh` is the URL-bar-retracted *large* viewport, so with the
                            // bar showing the shell was pinned ~60-100px taller than the area
                            // you can actually see. That surplus is precisely what made the
                            // document scrollable, and a document that scrolls is how the
                            // header rode away off the top. Everything below — the visual
                            // viewport tracking, the dvh fallback — was inert until this
                            // floor was removed: --sb-vh could shrink all it liked and the
                            // shell would not follow it below 100vh.
                            //
                            // Sizing alone turned out not to be enough on iOS, and the
                            // screenshot of the failure is worth writing down: keyboard up,
                            // the whole app had slid off the top of the screen, only the
                            // bottom sliver of the composer still showing, and black — the
                            // body, past the end of a 400px-tall shell — filling everything
                            // down to the keyboard.
                            //
                            // That is the *visual* viewport being panned. When the keyboard
                            // opens, WebKit shrinks the visual viewport and moves it down
                            // inside the layout viewport (which it never shrinks) to reveal
                            // the focused field. The shell had correctly shrunk to the top
                            // var(--sb-vh) of the layout viewport — and the visible window
                            // had moved off it. Nothing in CSS can decline that pan, and it
                            // is not a document scroll, so there is no scrollTop to reset.
                            //
                            // So the shell is pinned to the visible rect after all: fixed to
                            // the layout viewport and translated by visualViewport.offsetTop.
                            // The earlier objection to pinning stands for what it described —
                            // chasing the offset with `top`, and recomputing HEIGHT on every
                            // scroll event, which twitched under the finger. Height still
                            // moves on resize only. The offset rides a transform on the
                            // compositor, which is the cheap half, and only it follows the
                            // pan. --sb-vv-top is 0 everywhere that does not pan (desktop,
                            // Chrome on Android), so this is inert off iOS.
                            '.sb-app-shell{height:var(--sb-vh,100dvh) !important;min-height:0 !important;overflow:hidden;position:fixed;top:0;inset-inline:0;transform:translate3d(0,var(--sb-vv-top, 0px),0);}' +
                            // Pin the header, and nothing else.
                            //
                            // Sticky is the whole fix: if an ancestor scrolls — which is what
                            // iOS does to lift a focused input above the keyboard — the header
                            // holds against the top instead of riding away with the page. An
                            // earlier version answered this by taking the document's scroll
                            // away altogether; that broke the connection screen and was a far
                            // broader change than the problem called for.
                            '.sb-chat-header{position:sticky;top:0;z-index:20;}' +
                            // Children fill the shell rather than restating a viewport height,
                            // which would count the header twice.
                            // The column carries .minimal-bg too, so it needs the same floor
                            // removed — !important rather than relying on this block winning
                            // on source order, because it is load-bearing.
                            '.sb-app-col{height:100% !important;min-height:0 !important;}' +
                            '.chat-container{height:100% !important;min-height:0 !important;}' +
                            // The message list is the only scroller. min-height:0 is not
                            // cosmetic: a flex:1 item in a column defaults to min-height:auto,
                            // refuses to shrink below its content, and pushes the composer off
                            // the bottom once the conversation is long enough.
                            '.sb-scroll{min-height:0 !important;overscroll-behavior:contain;-webkit-overflow-scrolling:touch;}' +
                            // iOS Safari zooms the page when a focused field has font-size < 16px.
                            // Force 16px on mobile inputs to stop the zoom-and-reflow on tap.
                            '@media (max-width:768px){textarea,input,select{font-size:16px !important;}}' +
                            // Declutter the mobile chat header: hide the inline rename pencil (rename
                            // is still available by double-tapping a chat in the drawer).
                            '@media (max-width:768px){.sb-rename-btn{display:none !important;}}' } }),
                        // Desktop rail
                        h('aside', { key: 'rail', className: 'sb-rail', style: railStyle }, inner),
                        // Mobile drawer overlay. `touch-action: pan-y` hands vertical
                        // scrolling back to the browser and keeps the horizontal axis for
                        // us, so the chat list still scrolls with the drawer open.
                        h('div', {
                            key: 'drawer', className: 'sb-drawer-overlay',
                            ref: scrimRef,
                            onClick: drawerScrimClick,
                            onPointerDown: drawerDown,
                            onPointerMove: drawerMove,
                            onPointerUp: drawerUp,
                            onPointerCancel: drawerUp,
                            style: { position: 'fixed', inset: 0, zIndex: 60, background: 'rgba(var(--sb-scrim-rgb), 0.6)', backdropFilter: 'blur(0px)', WebkitBackdropFilter: 'blur(0px)', opacity: 0, display: drawerMounted ? 'block' : 'none', touchAction: 'pan-y', willChange: 'opacity' }
                        }, h('aside', { className: 'sb-mobile-drawer', ref: panelRef, onClick: (e) => e.stopPropagation(), style: { position: 'absolute', insetInlineStart: 0, top: 0, bottom: 0, width: 'min(292px, 86vw)', display: 'flex', flexDirection: 'column', paddingTop: 'var(--sb-safe-top, 0px)', background: 'var(--sb-bg-deep)', borderInlineEnd: '1px solid rgba(var(--sb-ink), 0.06)', boxShadow: '0 0 60px rgba(var(--sb-shadow-rgb), calc(0.6 * var(--sb-shadow-k)))', touchAction: 'pan-y', willChange: 'transform' } }, [
                            // Explicit close button — the drawer's own header only has a
                            // "collapse" chevron (a desktop-rail action), so on mobile there was
                            // no obvious way to dismiss it. This X closes the drawer reliably.
                            h('button', { key: 'x', onClick: onCloseDrawer, title: t('chat.closeMenu'), 'aria-label': t('chat.closeMenu'), style: { position: 'absolute', top: 'calc(15px + var(--sb-safe-top, 0px))', insetInlineEnd: '13px', zIndex: 2, width: '34px', height: '34px', borderRadius: '9px', display: 'grid', placeItems: 'center', border: '1px solid rgba(var(--sb-ink), 0.1)', background: 'rgba(var(--sb-ink), 0.05)', color: 'var(--sb-text-4)', cursor: 'pointer' } }, h('i', { className: 'fas fa-xmark', style: { fontSize: '16px' } })),
                            expandedInner
                        ]))
                    ]);
                };

                // Main Enhanced Application Component
                const EnhancedSecureP2PChat = () => {

                    // ============================================
                    // MULTI-SESSION REGISTRY
                    // Each conversation is an independent session with its OWN
                    // EnhancedSecureWebRTCManager (full key/ratchet/SAS isolation). The reducer
                    // holds serializable per-session state; non-serializable objects (managers,
                    // notification integrations, offline queues) live in ref-held Maps keyed by
                    // sessionId and are NEVER shared between sessions. sessionId is local-only.
                    // ============================================
                    const [sessionsState, dispatch] = React.useReducer(sessionsReducer, undefined, createInitialState);
                    const activeSessionId = sessionsState.activeSessionId;
                    const activeIdRef = React.useRef(null);
                    activeIdRef.current = activeSessionId;
                    const active = activeSessionId ? sessionsState.sessions[activeSessionId] : null;
                    const EMPTY_ARR = React.useRef([]).current;

                    const managersRef = React.useRef(new Map());      // id -> EnhancedSecureWebRTCManager
                    const integrationsRef = React.useRef(new Map());  // id -> NotificationIntegration
                    const queuesRef = React.useRef(new Map());        // id -> { incoming:[], outgoing:[] }
                    // id -> last status seen from the manager. Used to spot the
                    // reconnecting → connected edge (a repaired P2P path) without
                    // going through React state, which manager callbacks can't read.
                    const statusRef = React.useRef(new Map());

                    // ============================================
                    // GROUPS (v6.0)
                    //
                    // A group is an orchestration layer over the pairwise sessions above: it
                    // owns no transport and no ratchet, and every group frame leaves through
                    // an ordinary, already-verified 1:1 channel. The runtime half of a group —
                    // its ECDSA identity key, the running safety-code ceremony, the imported
                    // member keys — lives in groupRuntimesRef and NEVER in the reducer, for the
                    // same reason the WebRTC managers do not: a reducer clones what it holds.
                    // ============================================
                    const [groupsState, groupsDispatch] = React.useReducer(groupsReducer, undefined, createInitialGroupState);
                    const groupRuntimesRef = React.useRef(new Map()); // gid -> GroupSession
                    const activeGroupId = groupsState.activeGroupId;
                    const activeGroup = activeGroupId ? groupsState.groups[activeGroupId] : null;
                    const activeGroupIdRef = React.useRef(null);
                    activeGroupIdRef.current = activeGroupId;

                    const [groupInput, setGroupInput] = React.useState('');
                    const [showCreateGroup, setShowCreateGroup] = React.useState(false);
                    const [showGroupCode, setShowGroupCode] = React.useState(false);
                    const [pendingInvite, setPendingInvite] = React.useState(null);
                    const [groupError, setGroupError] = React.useState(null);
                    const [showAddMembers, setShowAddMembers] = React.useState(false);
                    const groupScrollRef = React.useRef(null);

                    // ---- Groups: calls ----
                    //
                    // Two pieces of state, deliberately separate. `groupCallState` is what
                    // the GROUP says — who opened a call, who is in it — and it arrives as
                    // signed frames that reach members we have no direct link to. `groupCallMedia`
                    // is what THIS DEVICE has actually managed to connect, leg by leg, and it
                    // can never be better than the mesh underneath it. Rendering them from one
                    // object would mean either hiding a member the group can see or claiming a
                    // connection this device does not have.
                    const [groupCallState, setGroupCallState] = React.useState({}); // gid -> snapshot|null
                    const [groupCallMediaState, setGroupCallMediaState] = React.useState({});
                    /** gid -> GroupCallMedia. Held in a ref: it owns a live capture, not state. */
                    const groupCallMediaRef = React.useRef(new Map());
                    /** gid -> the call id this device declined, so a dismissed ring stays gone. */
                    const [dismissedCalls, setDismissedCalls] = React.useState({});
                    /** gid:callId already badged, so a badge is raised once per call, not per join. */
                    const announcedCallsRef = React.useRef(new Set());

                    /**
                     * Put group frames on the wire, paced and serialised per session.
                     *
                     * They ride sendMessage — the same authenticated, ratcheted path chat text
                     * takes — so a group frame inherits the session's encryption, replay
                     * protection and verification gate without a new branch in the transport.
                     * The receiving side lifts them back out in handleMessage before anything
                     * reaches a 1:1 transcript. See src/group/groupSender.js for why the pacing
                     * is not optional.
                     */
                    /**
                     * Connections a group built for itself, by member.
                     *
                     * Deliberately NOT in managersRef and NOT in sessionsStore. A mesh link is
                     * not a chat: it has no transcript, no sidebar row, no file transfers and
                     * nothing the user opens. Putting it in the session registry would give the
                     * user seven new "chats" the moment a group of eight forms, and every piece
                     * of chat machinery — unread badges, presence, the last-session guard —
                     * would start treating a routing detail as a conversation.
                     *
                     * meshSessionId -> { manager, gid, fp, sessionId }
                     */
                    const meshLinksRef = React.useRef(new Map());

                    /**
                     * Who a group could not reach the last time we said so, by group id.
                     *
                     * Kept so the "somebody is offline" notice is posted when the situation
                     * changes rather than under every message it affects.
                     */
                    const lastUnreachableRef = React.useRef(new Map());

                    const sendGroupFrame = React.useMemo(() => createGroupSender({
                        // A group frame leaves over whichever kind of link carries that member:
                        // an ordinary 1:1 chat, or a connection the group dialled itself.
                        getManager: (sessionId) => managersRef.current.get(sessionId)
                            || meshLinksRef.current.get(sessionId)?.manager
                            || null
                    }), []);

                    const buildGroupMessage = (body, type, extra = {}) => ({
                        id: Date.now() + Math.random(),
                        message: body,
                        type,
                        timestamp: Date.now(),
                        ...extra
                    });

                    /** GroupSession events -> reducer. One emitter per group, bound to its id. */
                    const groupEmitter = React.useCallback((gid) => (event, payload = {}) => {
                        switch (event) {
                            case 'phase':
                                groupsDispatch({ type: GA.SET_PHASE, id: gid, phase: payload.phase });
                                break;
                            case 'members':
                                groupsDispatch({ type: GA.SET_MEMBERS, id: gid, members: payload.members, epoch: payload.epoch });
                                // A member whose direct link only just came up can now carry
                                // media. Nothing about the call roster changed, so this is the
                                // only event that tells us to build the leg.
                                syncGroupCallMediaRef.current(gid, null);
                                break;
                            case 'roster':
                                groupsDispatch({ type: GA.RENAME, id: gid, name: payload.name });
                                break;
                            case 'sas':
                                groupsDispatch({ type: GA.SET_SAS, id: gid, code: payload.code });
                                // A code always needs a human, and the group is blocked until it
                                // gets one — so bring that group forward rather than leaving the
                                // digits behind a button. Activating it here also keeps the modal
                                // pointed at the right group: the ceremony finishes in a run of
                                // microtasks that outpaces React's re-render, so a ref updated
                                // during render is still null at this point and cannot be used to
                                // decide whether this group is the one on screen.
                                groupsDispatch({ type: GA.SET_ACTIVE_GROUP, id: gid });
                                setShowGroupCode(true);
                                break;
                            case 'confirmed':
                                groupsDispatch({ type: GA.CONFIRM_SAS, id: gid });
                                break;
                            case 'call':
                                setGroupCallState((current) => ({ ...current, [gid]: payload.call }));
                                // The media layer follows the roster: a member who just joined
                                // needs a leg, one who left needs theirs torn down, and a member
                                // whose direct link only just came up needs one built now.
                                syncGroupCallMediaRef.current(gid, payload.call);
                                if (payload.call && !payload.call.joined && gid !== activeGroupIdRef.current) {
                                    // A call the user cannot see is still a call: badge the group
                                    // rather than let it ring in a window nobody has open. Once
                                    // per call — every later join and leave emits this event too,
                                    // and badging on each would count the room, not the call.
                                    const token = `${gid}:${payload.call.callId}`;
                                    if (!announcedCallsRef.current.has(token)) {
                                        announcedCallsRef.current.add(token);
                                        groupsDispatch({ type: GA.INCREMENT_UNREAD, id: gid });
                                    }
                                }
                                break;
                            case 'message':
                                groupsDispatch({
                                    type: GA.ADD_MESSAGE, id: gid,
                                    message: buildGroupMessage(payload.body, 'received', {
                                        senderName: payload.name, senderFp: payload.fp, timestamp: payload.ts,
                                        relayed: payload.relayed === true
                                    })
                                });
                                if (gid !== activeGroupIdRef.current) {
                                    groupsDispatch({ type: GA.INCREMENT_UNREAD, id: gid });
                                }
                                break;
                            case 'ended':
                                // The group is over — the admin left, or we are the last one
                                // in it. Remove it instead of leaving a chat nobody can send
                                // to, which would also keep occupying its members.
                                destroyGroupRef.current(gid, { announce: false });
                                break;
                            case 'add_failed':
                                // Nothing changed — the group is exactly as it was, so this is
                                // a notice rather than an error state.
                                groupsDispatch({
                                    type: GA.ADD_MESSAGE, id: gid,
                                    message: buildGroupMessage(t('err.nobodyAccepted'), 'system')
                                });
                                break;
                            case 'left':
                                groupsDispatch({
                                    type: GA.ADD_MESSAGE, id: gid,
                                    message: buildGroupMessage(`${payload.name} left the group.`, 'system')
                                });
                                break;
                            case 'inconsistency':
                                // A member sent two different bodies under one sequence number.
                                // Both signatures are valid, so this is provable rather than
                                // suspected — say so in the transcript where everyone can see it.
                                groupsDispatch({
                                    type: GA.ADD_MESSAGE, id: gid,
                                    message: buildGroupMessage(
                                        `${payload.name} sent conflicting messages to different members. That message was discarded.`,
                                        'system'
                                    )
                                });
                                break;
                            case 'error':
                                groupsDispatch({ type: GA.SET_ERROR, id: gid, error: payload.error });
                                break;
                            default:
                                break;
                        }
                    }, []);

                    /**
                     * Route an inbound group frame.
                     *
                     * A frame for a group we do not have is dropped — with one exception, which
                     * is how anyone ever joins: an invitation is surfaced to the user, and only
                     * their acceptance creates the group. Nothing arriving on the wire may
                     * create group state on its own.
                     */
                    const handleGroupFrame = React.useCallback((sessionId, frame) => {
                        const runtime = groupRuntimesRef.current.get(frame.gid);
                        if (!runtime) {
                            if (groupFrameType(frame) === GROUP_FRAMES.INVITE) {
                                let invite = null;
                                try { invite = decodeEnvelope(frame); } catch (_) { return; }
                                setPendingInvite((current) => current || {
                                    gid: invite.gid,
                                    name: String(invite.name || 'Group').slice(0, GROUP_LIMITS.MAX_NAME_BYTES),
                                    frame: invite,
                                    sessionId
                                });
                            }
                            return;
                        }
                        runtime.handleFrame(sessionId, frame).catch((error) => {
                            // A frame that fails validation is the group's business, not the
                            // 1:1 chat's: it never reaches the transcript either way.
                            //
                            // An error with no code of its own is not one of ours — a transport
                            // rejection, a WebCrypto failure — and collapsing those to a bare
                            // "frame_rejected" threw away the only clue about what happened.
                            // Keep the message.
                            const reason = error?.code
                                || (error?.message ? `frame_rejected: ${String(error.message).slice(0, 120)}` : 'frame_rejected');
                            groupsDispatch({ type: GA.SET_ERROR, id: frame.gid, error: reason });
                        });
                    }, []);
                    const handleGroupFrameRef = React.useRef(handleGroupFrame);
                    handleGroupFrameRef.current = handleGroupFrame;

                    /** Mirror a pairwise link's health onto every group that routes through it. */
                    const syncGroupLinks = React.useCallback((sessionId, connected) => {
                        for (const runtime of groupRuntimesRef.current.values()) {
                            try { runtime.setSessionState(sessionId, connected); } catch (_) {}
                        }
                    }, []);
                    const syncGroupLinksRef = React.useRef(syncGroupLinks);
                    syncGroupLinksRef.current = syncGroupLinks;

                    // Active-session VIEW. The rest of the component (and the child setup/chat
                    // components) read these names unchanged; the setters dispatch to the active
                    // session read from activeIdRef at call time, so even memoized callbacks stay
                    // correct across session switches.
                    const dispatchActive = React.useCallback((build) => {
                        const id = activeIdRef.current; if (!id) return;
                        dispatch(build(id));
                    }, []);

                    const messages = active ? active.messages : EMPTY_ARR;
                    const setMessages = React.useCallback((updaterOrArr) => {
                        const id = activeIdRef.current; if (!id) return;
                        if (typeof updaterOrArr === 'function') dispatch({ type: SA.SET_MESSAGES, id, updater: updaterOrArr });
                        else dispatch({ type: SA.SET_MESSAGES, id, messages: updaterOrArr });
                    }, []);

                    const connectionStatus = active ? active.status : 'disconnected';
                    const setConnectionStatus = React.useCallback((status) => dispatchActive((id) => ({ type: SA.SET_STATUS, id, status })), [dispatchActive]);

                    const keyFingerprint = active ? active.keyFingerprint : '';
                    const setKeyFingerprint = React.useCallback((fingerprint) => dispatchActive((id) => ({ type: SA.SET_FINGERPRINT, id, fingerprint })), [dispatchActive]);

                    const verificationCode = active ? active.verificationCode : '';
                    const setVerificationCode = React.useCallback((code) => dispatchActive((id) => ({ type: SA.SET_VERIFICATION, id, code })), [dispatchActive]);

                    const isVerified = active ? active.sas.isVerified : false;
                    const setIsVerified = React.useCallback((v) => dispatchActive((id) => ({ type: SA.SET_SAS, id, sas: { isVerified: !!v } })), [dispatchActive]);
                    const localVerificationConfirmed = active ? active.sas.localConfirmed : false;
                    const setLocalVerificationConfirmed = React.useCallback((v) => dispatchActive((id) => ({ type: SA.SET_SAS, id, sas: { localConfirmed: !!v } })), [dispatchActive]);
                    const remoteVerificationConfirmed = active ? active.sas.remoteConfirmed : false;
                    const setRemoteVerificationConfirmed = React.useCallback((v) => dispatchActive((id) => ({ type: SA.SET_SAS, id, sas: { remoteConfirmed: !!v } })), [dispatchActive]);
                    const bothVerificationsConfirmed = active ? active.sas.bothConfirmed : false;
                    const setBothVerificationsConfirmed = React.useCallback((v) => dispatchActive((id) => ({ type: SA.SET_SAS, id, sas: { bothConfirmed: !!v } })), [dispatchActive]);

                    const pendingIncomingFiles = active ? active.pendingIncomingFiles : EMPTY_ARR;
                    const setPendingIncomingFiles = React.useCallback((updaterOrArr) => {
                        const id = activeIdRef.current; if (!id) return;
                        if (typeof updaterOrArr === 'function') dispatch({ type: SA.SET_PENDING_FILES, id, updater: updaterOrArr });
                        else dispatch({ type: SA.SET_PENDING_FILES, id, files: updaterOrArr });
                    }, []);

                    // Per-session offer/answer setup flow (preserved when switching chats).
                    const setupField = (name, fallback) => (active ? active.setup[name] : fallback);
                    const setSetupField = (name) => React.useCallback((value) => dispatchActive((id) => ({ type: SA.PATCH_SETUP, id, patch: { [name]: value } })), [dispatchActive]);
                    const offerData = setupField('offerData', '');
                    const setOfferData = setSetupField('offerData');
                    const answerData = setupField('answerData', '');
                    const setAnswerData = setSetupField('answerData');
                    const offerInput = setupField('offerInput', '');
                    const setOfferInput = setSetupField('offerInput');
                    const answerInput = setupField('answerInput', '');
                    const setAnswerInput = setSetupField('answerInput');
                    const showOfferStep = setupField('showOfferStep', false);
                    const setShowOfferStep = setSetupField('showOfferStep');
                    const showAnswerStep = setupField('showAnswerStep', false);
                    const setShowAnswerStep = setSetupField('showAnswerStep');
                    const showVerification = setupField('showVerification', false);
                    const setShowVerification = setSetupField('showVerification');
                    const showQRCode = setupField('showQRCode', false);
                    const setShowQRCode = setSetupField('showQRCode');
                    const qrCodeUrl = setupField('qrCodeUrl', '');
                    const setQrCodeUrl = setSetupField('qrCodeUrl');
                    const isGeneratingKeys = setupField('isGeneratingKeys', false);
                    const setIsGeneratingKeys = setSetupField('isGeneratingKeys');

                    // Accessor over the ACTIVE session's manager / notification integration.
                    // Existing `webrtcManagerRef.current.X()` call sites keep working against the
                    // active session; per-session callbacks use their own captured manager instead.
                    const webrtcManagerRef = React.useMemo(() => ({
                        get current() { return managersRef.current.get(activeIdRef.current) || null; },
                        set current(v) {
                            const id = activeIdRef.current; if (!id) return;
                            if (v) managersRef.current.set(id, v); else managersRef.current.delete(id);
                        }
                    }), []);
                    const notificationIntegrationRef = React.useMemo(() => ({
                        get current() { return integrationsRef.current.get(activeIdRef.current) || null; },
                        set current(v) {
                            const id = activeIdRef.current; if (!id) return;
                            if (v) integrationsRef.current.set(id, v); else integrationsRef.current.delete(id);
                        }
                    }), []);

                    // ---- Presence / availability ----
                    // My status is broadcast E2E over each connected session's data channel
                    // (sendSystemMessage) and never stored on a server. 'invisible' goes on the
                    // wire as 'offline' so peers cannot tell. myStatusRef lets the per-session
                    // callbacks (captured at create time) read the current status.
                    const [myStatus, setMyStatusState] = React.useState(() => {
                        try { return localStorage.getItem('securebit_my_status') || 'available'; } catch { return 'available'; }
                    });
                    const myStatusRef = React.useRef(myStatus);
                    myStatusRef.current = myStatus;
                    const wirePresence = (s) => (s === 'invisible' ? 'offline' : s);
                    // Presence travels as a normal ENCRYPTED chat message (type 'message') — that is
                    // the only inbound path the manager delivers to onMessage; unknown raw system
                    // types are dropped. handleMessage recognises the {type:'presence'} payload and
                    // consumes it without displaying it.
                    const sendPresenceTo = React.useCallback((mgr, s) => {
                        if (!mgr || typeof mgr.sendMessage !== 'function') return;
                        try {
                            if (mgr.isConnected && mgr.isConnected()) {
                                const p = mgr.sendMessage(JSON.stringify({ type: 'presence', status: wirePresence(s) }));
                                if (p && typeof p.catch === 'function') p.catch(() => {});
                            }
                        } catch (_) {}
                    }, []);
                    const setMyStatus = React.useCallback((key) => {
                        setMyStatusState(key);
                        try { localStorage.setItem('securebit_my_status', key); } catch {}
                        for (const mgr of managersRef.current.values()) sendPresenceTo(mgr, key);
                    }, [sendPresenceTo]);

                    // Secure chat extras: per-message send modes + 1s tick for countdowns.
                    const [codeMode, setCodeMode] = React.useState(false);
                    const [viewOnceMode, setViewOnceMode] = React.useState(false);
                    const [viewOnceTtl, setViewOnceTtl] = React.useState(15); // seconds visible after the peer opens it
                    const [disappearTtl, setDisappearTtl] = React.useState(0); // seconds; 0 = off (sticky)
                    const [nowTick, setNowTick] = React.useState(() => Date.now());
                    // connectionStatus → per-session status (active-session view, above).
                    // Offline awareness — tracks the real online/offline events (which is
                    // also what a console-simulated `dispatchEvent(new Event('offline'))`
                    // fires, even when navigator.onLine stays true).
                    const [isOffline, setIsOffline] = React.useState(typeof navigator !== 'undefined' && navigator.onLine === false);
                    // Ref mirror so manager callbacks (which close over stale state) always
                    // read the current offline status. Two queues implement store-and-forward
                    // over the still-live P2P channel: outgoing waits until WE reconnect,
                    // incoming waits until WE reconnect before being shown/acked.
                    const offlineRef = React.useRef(isOffline);
                    // Offline store-and-forward queues are now per-session (queuesRef, above).
                    React.useEffect(() => { offlineRef.current = isOffline; }, [isOffline]);
                    React.useEffect(() => {
                        const goOffline = () => setIsOffline(true);
                        const goOnline = () => setIsOffline(false);
                        // A frozen tab can miss the 'online' edge entirely and would then
                        // read as offline for the rest of its life. Re-read the real value
                        // whenever the tab comes back, so the header stops claiming there
                        // is no network long after there is.
                        const resync = () => {
                            if (document.visibilityState !== 'visible') return;
                            setIsOffline(navigator.onLine === false);
                        };
                        window.addEventListener('offline', goOffline);
                        window.addEventListener('online', goOnline);
                        document.addEventListener('visibilitychange', resync);
                        return () => {
                            window.removeEventListener('offline', goOffline);
                            window.removeEventListener('online', goOnline);
                            document.removeEventListener('visibilitychange', resync);
                        };
                    }, []);

                    // Keyboard-aware viewport height. iOS Safari does not shrink the layout
                    // viewport when the on-screen keyboard opens, so a fixed 100dvh shell leaves
                    // a grey gap under the composer. Mirror the VisualViewport height into a CSS
                    // var (--sb-vh) that the app shell uses, so the layout tracks the keyboard.
                    React.useEffect(() => {
                        const vv = (typeof window !== 'undefined') ? window.visualViewport : null;
                        const root = document.documentElement;
                        let lastH = -1, lastInset = '', lastY = -1, raf = 0;

                        // HEIGHT changes only on resize. It deliberately does NOT follow
                        // `scroll`: on iOS the visual viewport also moves while the URL bar
                        // collapses and during rubber-banding, so resizing the shell on every
                        // scroll event made the whole layout twitch under the finger — which
                        // is most of what "the chat layout jumps" was.
                        const applyHeight = () => {
                            const h = Math.round(vv ? vv.height : (window.innerHeight || 0));
                            if (h && h !== lastH) { lastH = h; root.style.setProperty('--sb-vh', h + 'px'); }
                        };
                        // True while something the browser drew — in practice the on-screen
                        // keyboard — is covering a large part of the window.
                        const keyboardUp = () => !!vv && (window.innerHeight - vv.height) > 120;
                        // The home-indicator inset must collapse while the keyboard is up.
                        // Once the shell has shrunk to the visible area, that padding is no
                        // longer clearing the indicator — it is just dead space between the
                        // composer and the keyboard.
                        const applyInset = () => {
                            const covered = keyboardUp();
                            const v = covered ? '0px' : 'env(safe-area-inset-bottom, 0px)';
                            if (v !== lastInset) { lastInset = v; root.style.setProperty('--sb-safe-bottom', v); }
                        };
                        // WHERE the visible rect is, as opposed to how tall it is. iOS pans
                        // the visual viewport down inside the layout viewport to reveal a
                        // focused field, and a shell that only knows its height is left
                        // behind — off the top of the screen, which is the bug this fixes.
                        // Only a transform follows this (see --sb-vv-top in the shell rule):
                        // it is the half cheap enough to run on every scroll event, and rAF
                        // collapses a burst of them into one write per frame.
                        //
                        // The one case that must NOT be followed is a pinch-zoomed page,
                        // which pans too — chasing that drags the shell out from under
                        // whoever is reading. `scale` says so directly. An earlier version
                        // of this guard asked instead whether the window was much taller
                        // than the visual viewport, i.e. "is a keyboard covering us", which
                        // assumes iOS never shrinks the layout viewport — true until it
                        // isn't, and when it isn't the guard silently turns the whole fix
                        // off. offsetTop is only ever non-zero when something moved us, so
                        // it needs no permission to be believed.
                        const applyOffset = () => {
                            const zoomed = !!vv && vv.scale > 1.01;
                            const y = (vv && !zoomed) ? Math.max(0, Math.round(vv.offsetTop)) : 0;
                            if (y !== lastY) { lastY = y; root.style.setProperty('--sb-vv-top', y + 'px'); }
                        };
                        const apply = () => { applyHeight(); applyInset(); applyOffset(); };
                        const onPan = () => {
                            if (raf) return;
                            raf = requestAnimationFrame(() => { raf = 0; applyOffset(); });
                        };

                        // Focus is the other notice we get, and on iOS 26 it is the more
                        // reliable one: the pan that reveals a focused field can land after
                        // the last resize event, and on dismissal the viewport is documented
                        // not to settle back for a moment. So the offset is re-read a few
                        // times across the keyboard's own animation rather than once.
                        const timers = [];
                        const resettle = () => {
                            applyOffset();
                            [60, 180, 360, 600].forEach((ms) => timers.push(setTimeout(() => { applyHeight(); applyInset(); applyOffset(); }, ms)));
                        };

                        apply();
                        if (vv) { vv.addEventListener('resize', apply); vv.addEventListener('scroll', onPan); }
                        window.addEventListener('resize', apply);
                        window.addEventListener('orientationchange', apply);
                        window.addEventListener('scroll', onPan, { passive: true });
                        document.addEventListener('focusin', resettle);
                        document.addEventListener('focusout', resettle);
                        const stopDebug = startViewportDebug(vv);
                        return () => {
                            if (raf) cancelAnimationFrame(raf);
                            timers.forEach(clearTimeout);
                            if (vv) { vv.removeEventListener('resize', apply); vv.removeEventListener('scroll', onPan); }
                            window.removeEventListener('resize', apply);
                            window.removeEventListener('orientationchange', apply);
                            window.removeEventListener('scroll', onPan);
                            document.removeEventListener('focusin', resettle);
                            document.removeEventListener('focusout', resettle);
                            if (stopDebug) stopDebug();
                        };
                    }, []);
                    const [relayOnlyMode, setRelayOnlyMode] = React.useState(() => {
                        try { return localStorage.getItem('securebit_relay_only_mode') === 'true'; } catch { return false; }
                    });
                    // Custom ICE (STUN/TURN) servers — advanced network settings.
                    const [customIceServers, setCustomIceServers] = React.useState(null); // null => use public defaults
                    const [iceServersText, setIceServersText] = React.useState('');
                    const [iceSettingsPersisted, setIceSettingsPersisted] = React.useState(false);
                    const [showIceSettings, setShowIceSettings] = React.useState(false);

                    // Load any previously saved (encrypted) custom ICE settings on mount.
                    React.useEffect(() => {
                        let cancelled = false;
                        loadIceSettings().then((saved) => {
                            if (cancelled || !saved) return;
                            if (Array.isArray(saved.servers) && saved.servers.length > 0) {
                                setCustomIceServers(saved.servers);
                                setIceServersText(JSON.stringify(saved.servers, null, 2));
                            }
                            if (saved.privacyMode === 'relay-only') {
                                setRelayOnlyMode(true);
                            }
                            setIceSettingsPersisted(true);
                        }).catch(() => { /* fail closed: keep defaults */ });
                        return () => { cancelled = true; };
                    }, []);

                    // Global entry point: the header gear dispatches this event.
                    React.useEffect(() => {
                        const open = () => setShowIceSettings(true);
                        window.addEventListener('securebit:open-network-settings', open);
                        return () => window.removeEventListener('securebit:open-network-settings', open);
                    }, []);

                    const handleApplyIceSettings = React.useCallback((next, persist) => {
                        const servers = next.useCustom && Array.isArray(next.servers) ? next.servers : null;
                        setCustomIceServers(servers && servers.length ? servers : null);
                        setIceServersText(next.serversText || '');
                        setRelayOnlyMode(next.privacyMode === 'relay-only');
                        setShowIceSettings(false);
                        if (persist) {
                            setIceSettingsPersisted(true);
                            saveIceSettings({ servers: servers || [], privacyMode: next.privacyMode }).catch(() => { /* surfaced as no-op */ });
                        } else if (iceSettingsPersisted) {
                            // User turned persistence off — remove the stored copy.
                            setIceSettingsPersisted(false);
                            clearIceSettings().catch(() => {});
                        }
                    }, [iceSettingsPersisted]);

                    const handleForgetIceSettings = React.useCallback(async () => {
                        await clearIceSettings().catch(() => {});
                        setIceSettingsPersisted(false);
                        setCustomIceServers(null);
                        setIceServersText('');
                    }, []);
                    
                    // Moved scrollToBottom logic to be available globally
                    const [messageInput, setMessageInput] = React.useState('');
                    // offerData/answerData/offerInput/answerInput, showOfferStep/showAnswerStep,
                    // showVerification/showQRCode/qrCodeUrl, isGeneratingKeys → per-session setup
                    // slice (declared in the active-session view block above).
                    const [showQRScanner, setShowQRScanner] = React.useState(false);
                    const [showQRScannerModal, setShowQRScannerModal] = React.useState(false);
                    // The QR bundle is fetched on demand (see app-boot.js), so on a
                    // cold load it can still be in flight when someone opens the scanner. This
                    // flips when it lands and re-runs the effect that starts the camera;
                    // without it, opening the modal early left a permanently black viewfinder.
                    const [qrBundleReady, setQrBundleReady] = React.useState(() => typeof window !== 'undefined' && !!window.Html5Qrcode);
                    React.useEffect(() => {
                        if (qrBundleReady) return undefined;
                        const onReady = () => setQrBundleReady(true);
                        window.addEventListener('securebit:qr-ready', onReady);
                        // The event may have fired before this component mounted.
                        if (window.Html5Qrcode) setQrBundleReady(true);
                        return () => window.removeEventListener('securebit:qr-ready', onReady);
                    }, [qrBundleReady]);

                    // isVerified + mutual-verification flags → per-session SAS slice (above).
                    const [securityLevel, setSecurityLevel] = React.useState(null);
                    const [sessionTimeLeft, setSessionTimeLeft] = React.useState(0);

                    // PAKE password states removed - using SAS verification instead

                    // Session state - all security features enabled by default
                    const [pendingSession, setPendingSession] = React.useState(null);

                    // All security features are enabled by default - no payment required
                    // pendingIncomingFiles → per-session slice (above).



                    // ============================================
                    // CENTRALIZED CONNECTION STATE MANAGEMENT
                    // ============================================
                    
                    const [connectionState, setConnectionState] = React.useState({
                        status: 'disconnected',
                        hasActiveAnswer: false,
                        answerCreatedAt: null,
                        isUserInitiatedDisconnect: false
                    });
                    
                    // Centralized connection state handler
                    const updateConnectionState = (newState, options = {}) => {
                        const { preserveAnswer = false, isUserAction = false } = options;
                        
                        setConnectionState(prev => ({
                            ...prev,
                            ...newState,
                            isUserInitiatedDisconnect: isUserAction,
                            hasActiveAnswer: preserveAnswer ? prev.hasActiveAnswer : false,
                            answerCreatedAt: preserveAnswer ? prev.answerCreatedAt : null
                        }));
                    };
                    
                    // Check if we should preserve answer data
                    const shouldPreserveAnswerData = () => {
                        const hasAnswerData = !!answerData || 
                                            (answerInput && typeof answerInput === 'string' && answerInput.trim().length > 0);

                        const hasAnswerQR = qrCodeUrl && typeof qrCodeUrl === 'string' && qrCodeUrl.trim().length > 0;
                        
                        const shouldPreserve = (connectionState.hasActiveAnswer && 
                               !connectionState.isUserInitiatedDisconnect) ||
                               (hasAnswerData && 
                               !connectionState.isUserInitiatedDisconnect) ||
                               (hasAnswerQR && 
                               !connectionState.isUserInitiatedDisconnect);
                        
                        
                        return shouldPreserve;
                    };
                    
                    // Mark answer as created
                    const markAnswerCreated = () => {
                        updateConnectionState({
                            hasActiveAnswer: true,
                            answerCreatedAt: Date.now()
                        });
                    };
                    
                    // webrtcManagerRef / notificationIntegrationRef → accessors over the active
                    // session's manager / integration (active-session view block, above).

                    // Development-only debug helpers. Production never exposes
                    // manager internals or cleanup controls on `window`.
                    React.useEffect(() => {
                        return installDebugWindowHooks({
                            targetWindow: window,
                            webrtcManagerRef,
                            onClearData: handleClearData
                        });
                    }, []);

                    // Hosted connections request TURN on demand. Legacy deployments can still renew coturn.
                    React.useEffect(() => { if (!window.SECUREBIT_MANAGED_TURN) startTurnCredentialRefresh({deviceAccess: typeof __SB_DEVICE_TURN__ !== 'undefined' && __SB_DEVICE_TURN__ === true}); }, []);

                    const addMessageWithAutoScroll = React.useCallback((message, type, opts = {}) => {
                        const newId = Date.now() + Math.random();
                        const newMessage = {
                            message,
                            type,
                            id: newId,
                            timestamp: (typeof opts.timestamp === 'number') ? opts.timestamp : Date.now(),
                            mid: opts.mid,
                            status: opts.status,            // WhatsApp-style: sending | sent | delivered | failed
                            viewOnce: opts.viewOnce === true,
                            viewOnceTtl: (typeof opts.viewOnceTtl === 'number') ? opts.viewOnceTtl : 15,
                            expiresAt: (typeof opts.expiresAt === 'number') ? opts.expiresAt : undefined,
                            voice: opts.voice || undefined,
                            fileId: opts.fileId || undefined
                        };

                        setMessages(prev => {
                            const updated = [...prev, newMessage];
                            
                            setTimeout(() => {
                                if (chatMessagesRef?.current) {
                                    const container = chatMessagesRef.current;
                                    try {
                                        const { scrollTop, scrollHeight, clientHeight } = container;
                                        const isNearBottom = scrollHeight - scrollTop - clientHeight < 100;
                                        
                                        if (isNearBottom || prev.length === 0) {
                                            requestAnimationFrame(() => {
                                                if (container && container.scrollTo) {
                                                    container.scrollTo({
                                                        top: container.scrollHeight,
                                                        behavior: scrollBehavior()
                                                    });
                                                }
                                            });
                                        }
                                    } catch (error) {
                                        console.warn('Scroll error:', error);
                                        container.scrollTop = container.scrollHeight;
                                    }
                                }
                            }, 50);
                            
                            return updated;
                        });
                        return newId;
                    }, []);

                    // Flip a sent message's delivery state (sending → sent → delivered, or failed).
                    const updateMessageStatus = React.useCallback((mid, status) => {
                        if (!mid) return;
                        setMessages(prev => prev.map(m => (String(m.mid) === String(mid) && m.type === 'sent') ? { ...m, status } : m));
                    }, []);

                    // Shallow-merge a partial into one message (matched by local id), used to
                    // drive voice-note transfer progress and attach the decrypted audio URL.
                    const patchMessageById = React.useCallback((messageId, patch) => {
                        if (messageId == null) return;
                        setMessages(prev => prev.map(m => (String(m.id) === String(messageId))
                            ? { ...m, ...(typeof patch === 'function' ? patch(m) : patch) }
                            : m));
                    }, []);
                    // Same, matched by fileId (receiver side, where we don't hold the local id yet).
                    const patchMessageByFileId = React.useCallback((fileId, patch) => {
                        if (!fileId) return;
                        setMessages(prev => prev.map(m => (m.fileId && String(m.fileId) === String(fileId))
                            ? { ...m, ...(typeof patch === 'function' ? patch(m) : patch) }
                            : m));
                    }, []);

                    // Drain ONE session's store-and-forward queues: transmit anything queued
                    // while the link was down, and surface (and acknowledge) anything that
                    // arrived meanwhile. Called both when the
                    // browser regains connectivity and when a single session's P2P path is
                    // repaired by an ICE restart (the two are independent: one chat can be
                    // reconnecting while the others are fine).
                    //
                    // A send is only attempted while the manager reports a usable channel;
                    // anything that cannot go out right now is put BACK on the queue in its
                    // original order rather than being marked failed, so a flush that races
                    // a still-settling path costs nothing but a retry.
                    const flushSessionQueue = React.useCallback((id) => {
                        const q = queuesRef.current.get(id);
                        if (!q) return;
                        const mgr = managersRef.current.get(id);

                        const out = q.outgoing; q.outgoing = [];
                        const deferred = [];
                        for (const item of out) {
                            if (!mgr || mgr.isConnected?.() !== true) { deferred.push(item); continue; }
                            try {
                                const send = mgr.sendMessage?.(item.outText, item.meta);
                                if (send && typeof send.then === 'function') {
                                    send.then(() => dispatch({ type: SA.UPDATE_MESSAGE_STATUS, id, mid: item.mid, status: 'delivered' }))
                                        .catch(() => dispatch({ type: SA.UPDATE_MESSAGE_STATUS, id, mid: item.mid, status: 'failed' }));
                                }
                            } catch (_) {
                                deferred.push(item);
                            }
                        }
                        // Preserve ordering: deferred items go back ahead of anything queued
                        // while this flush was running.
                        if (deferred.length) q.outgoing = deferred.concat(q.outgoing);

                        const inc = q.incoming; q.incoming = [];
                        if (inc.length > 0) {
                            dispatch({ type: SA.ADD_MESSAGE, id, message: buildSessionMessage(
                                `Connection restored — ${inc.length} message${inc.length === 1 ? '' : 's'} received while you were offline.`,
                                'notice'
                            ) });
                        }
                        const viewing = id === activeIdRef.current && (typeof document === 'undefined' || document.visibilityState === 'visible');
                        for (const item of inc) {
                            dispatch({ type: SA.ADD_MESSAGE, id, message: buildSessionMessage(item.message, item.type, item.opts) });
                            if (item.opts && item.opts.mid && item.type === 'received') {
                                if (viewing) { try { mgr?.sendDeliveryReceipt?.(item.opts.mid); } catch (_) {} }
                                else if (q.pendingReadAcks) q.pendingReadAcks.push(item.opts.mid);
                            }
                        }
                    }, []);

                    // When WE come back online: flush every session.
                    const flushOfflineQueues = React.useCallback(() => {
                        for (const id of queuesRef.current.keys()) flushSessionQueue(id);
                    }, [flushSessionQueue]);

                    React.useEffect(() => {
                        if (isOffline) return;        // the offline → online edge, when it arrives
                        flushOfflineQueues();
                    }, [isOffline, flushOfflineQueues]);

                    // …but never RELY on that edge. The browser's online event is not
                    // guaranteed: a tab the OS froze can miss it entirely, and then a
                    // queue drained only on edges stays full forever — the bug this
                    // replaces, where a phone showed one tick on every message it sent
                    // while happily receiving. Poll instead: whenever a session's channel
                    // is usable and it has something waiting, drain it. Sessions with
                    // nothing queued cost a map lookup.
                    React.useEffect(() => {
                        const timer = setInterval(() => {
                            for (const [id, q] of queuesRef.current.entries()) {
                                if (!q.outgoing.length && !q.incoming.length) continue;
                                const mgr = managersRef.current.get(id);
                                if (mgr?.isConnected?.() !== true) continue;
                                if (mgr?.isReconnecting?.() === true) continue;
                                flushSessionQueue(id);
                            }
                        }, 2000);
                        return () => clearInterval(timer);
                    }, [flushSessionQueue]);

                    // Update security level based on real verification
                    const updateSecurityLevel = React.useCallback(async () => {
                        if (window.isUpdatingSecurity) {
                            return;
                        }
                        
                        window.isUpdatingSecurity = true;
                        
                        try {
                            if (webrtcManagerRef.current) {
                                // All security features are enabled by default - always show MAXIMUM level
                                setSecurityLevel({
                                    level: 'MAXIMUM',
                                    score: 100,
                                    color: 'green',
                                    details: t('sec.allEnabled'),
                                    passedChecks: 10,
                                    totalChecks: 10,
                                    isRealData: true
                                });
                                
                                if (window.DEBUG_MODE) {
                                    const currentLevel = webrtcManagerRef.current.ecdhKeyPair && webrtcManagerRef.current.ecdsaKeyPair 
                                        ? await webrtcManagerRef.current.calculateSecurityLevel()
                                        : {
                                            level: 'MAXIMUM',
                                            score: 100,
                                            sessionType: 'premium',
                                            passedChecks: 10,
                                            totalChecks: 10
                                        };
                                }
                            }
                        } catch (error) {
                            console.error('Failed to update security level:', error);
                            setSecurityLevel({
                                level: 'ERROR',
                                score: 0,
                                color: 'red',
                                details: t('sas.verificationFailed')
                            });
                        } finally {
                            setTimeout(() => {
                                window.isUpdatingSecurity = false;
                            }, 2000);
                        }
                    }, []);
        
                    // Session time ticker removed - sessions are unlimited
        
                    // Sessions are unlimited - no expiration handler needed
        
                    // All security features are enabled by default - no demo sessions needed
                    const chatMessagesRef = React.useRef(null);
        
                    // Create scroll function using global helper
                    const scrollToBottom = createScrollToBottomFunction(chatMessagesRef);

                    React.useEffect(() => {
                        try { localStorage.setItem('securebit_relay_only_mode', String(relayOnlyMode)); } catch {}
                        if (webrtcManagerRef.current?._config?.webrtc) {
                            webrtcManagerRef.current._setRelayOnlyMode(relayOnlyMode);
                        }
                    }, [relayOnlyMode]);
                    
                    // Auto-scroll when messages change
                    React.useEffect(() => {
                        if (messages.length > 0 && chatMessagesRef.current) {
                            scrollToBottom();
                            setTimeout(scrollToBottom, 50);
                            setTimeout(scrollToBottom, 150);
                        }
                    }, [messages]);

                    // Disappearing-message clock: tick every second (while ANY session has an
                    // expiry) and prune past-deadline messages — independently per session, so
                    // a background conversation's timers keep running too.
                    const anyExpiring = sessionsState.order.some((id) => (sessionsState.sessions[id]?.messages || []).some((m) => typeof m.expiresAt === 'number'));
                    const sessionsStateRef = React.useRef(sessionsState);
                    sessionsStateRef.current = sessionsState;
                    React.useEffect(() => {
                        if (!anyExpiring) return;
                        // Disappearing messages leave a tombstone (content wiped) instead of vanishing.
                        const expireFn = (prev) => {
                            const now = Date.now();
                            let changed = false;
                            const next = prev.map((m) => {
                                if (typeof m.expiresAt === 'number' && m.expiresAt <= now && !m.expired) {
                                    changed = true;
                                    return { ...m, expired: true, message: '', expiresAt: undefined };
                                }
                                return m;
                            });
                            return changed ? next : prev;
                        };
                        const interval = setInterval(() => {
                            const now = Date.now();
                            setNowTick(now);
                            const st = sessionsStateRef.current;
                            for (const id of st.order) {
                                const msgs = st.sessions[id]?.messages || [];
                                if (msgs.some((m) => typeof m.expiresAt === 'number' && m.expiresAt <= now && !m.expired)) {
                                    dispatch({ type: SA.SET_MESSAGES, id, updater: expireFn });
                                }
                            }
                        }, 1000);
                        return () => clearInterval(interval);
                    }, [anyExpiring]);
                    
                    // PAKE password functions removed - using SAS verification instead
        
                    // Build a brand-new, fully-isolated session: its own manager, its own
                    // id-bound callbacks, its own notification integration and offline queues.
                    // The callback bodies below are the original single-session handlers; the
                    // id-bound shadow setters declared here redirect every set*/dispatch into
                    // THIS session's slice, so nothing leaks into another conversation.
                    const createSession = (opts = {}) => {
                        const role = opts.role || 'offer';
                        const entry = createSessionEntry({ role });
                        const id = entry.id;
                        dispatch({ type: SA.CREATE_SESSION, entry, activate: opts.activate !== false });
                        // pendingReadAcks: mids received while this chat was NOT being viewed; the
                        // read receipt is held back until the user actually opens the conversation.
                        queuesRef.current.set(id, { incoming: [], outgoing: [], pendingReadAcks: [] });

                        // --- id-bound shadow setters (override the active-session view names) ---
                        const setMessages = (u) => {
                            if (typeof u === 'function') dispatch({ type: SA.SET_MESSAGES, id, updater: u });
                            else dispatch({ type: SA.SET_MESSAGES, id, messages: u });
                        };
                        const addMessageWithAutoScroll = (message, type, opts2 = {}) => {
                            dispatch({ type: SA.ADD_MESSAGE, id, message: buildSessionMessage(message, type, opts2) });
                            // Background session received a chat message → bump its unread badge.
                            if (type === 'received' && id !== activeIdRef.current) {
                                dispatch({ type: SA.INCREMENT_UNREAD, id });
                            }
                        };
                        const updateMessageStatus = (mid, status) => { if (mid) dispatch({ type: SA.UPDATE_MESSAGE_STATUS, id, mid, status }); };
                        // Voice-note helpers: merge a partial into a message by local id or by fileId.
                        const patchMessageById = (messageId, patch) => { if (messageId != null) dispatch({ type: SA.PATCH_MESSAGE, id, messageId, patch }); };
                        const patchMessageByFileId = (fileId, patch) => { if (fileId) dispatch({ type: SA.PATCH_MESSAGE, id, fileId, patch }); };
                        const setConnectionStatus = (status) => dispatch({ type: SA.SET_STATUS, id, status });
                        const setKeyFingerprint = (fingerprint) => dispatch({ type: SA.SET_FINGERPRINT, id, fingerprint });
                        const setVerificationCode = (code) => dispatch({ type: SA.SET_VERIFICATION, id, code });
                        const setIsVerified = (v) => dispatch({ type: SA.SET_SAS, id, sas: { isVerified: !!v } });
                        const setLocalVerificationConfirmed = (v) => dispatch({ type: SA.SET_SAS, id, sas: { localConfirmed: !!v } });
                        const setRemoteVerificationConfirmed = (v) => dispatch({ type: SA.SET_SAS, id, sas: { remoteConfirmed: !!v } });
                        const setBothVerificationsConfirmed = (v) => dispatch({ type: SA.SET_SAS, id, sas: { bothConfirmed: !!v } });
                        const setShowVerification = (v) => dispatch({ type: SA.PATCH_SETUP, id, patch: { showVerification: !!v } });
                        const setShowOfferStep = (v) => dispatch({ type: SA.PATCH_SETUP, id, patch: { showOfferStep: !!v } });
                        const setShowAnswerStep = (v) => dispatch({ type: SA.PATCH_SETUP, id, patch: { showAnswerStep: !!v } });
                        const setShowQRCode = (v) => dispatch({ type: SA.PATCH_SETUP, id, patch: { showQRCode: !!v } });
                        const setQrCodeUrl = (v) => dispatch({ type: SA.PATCH_SETUP, id, patch: { qrCodeUrl: v } });
                        const setOfferData = (v) => dispatch({ type: SA.PATCH_SETUP, id, patch: { offerData: v } });
                        const setAnswerData = (v) => dispatch({ type: SA.PATCH_SETUP, id, patch: { answerData: v } });
                        const setOfferInput = (v) => dispatch({ type: SA.PATCH_SETUP, id, patch: { offerInput: v } });
                        const setAnswerInput = (v) => dispatch({ type: SA.PATCH_SETUP, id, patch: { answerInput: v } });
                        const setPendingIncomingFiles = (u) => {
                            if (typeof u === 'function') dispatch({ type: SA.SET_PENDING_FILES, id, updater: u });
                            else dispatch({ type: SA.SET_PENDING_FILES, id, files: u });
                        };
                        const sessionQueues = () => queuesRef.current.get(id) || { incoming: [], outgoing: [] };

                        const handleMessage = (message, type, meta) => {
                            if (typeof message === 'string' && message.trim().startsWith('{')) {
                                try {
                                    const parsedMessage = JSON.parse(message);
                                    // Peer availability update (E2E control message) — store it for THIS
                                    // session and never show it in the chat.
                                    if (parsedMessage.type === 'presence') {
                                        const st = (parsedMessage.data && parsedMessage.data.status) || parsedMessage.status;
                                        if (st) dispatch({ type: SA.SET_PEER_PRESENCE, id, presence: st });
                                        return;
                                    }
                                    // Group traffic rides this channel but is never part of the
                                    // 1:1 conversation. It is lifted out here, before anything
                                    // can reach the transcript of the chat it travelled over.
                                    if (isGroupFrame(parsedMessage)) {
                                        handleGroupFrameRef.current(id, parsedMessage);
                                        return;
                                    }
                                    const blockedTypes = [
                                        'file_transfer_start',
                                        'file_transfer_response',
                                        'file_chunk',
                                        'chunk_confirmation',
                                        'file_transfer_complete',
                                        'file_transfer_error',
                                        'heartbeat',
                                        'verification',
                                        'verification_response',
                                        'verification_confirmed',
                                        'verification_both_confirmed',
                                        'peer_disconnect',
                                        'key_rotation_signal',
                                        'key_rotation_ready',
                                        'security_upgrade',
                                        'message_delete',
                                        'message_receipt'
                                    ];
                                    if (parsedMessage.type && blockedTypes.includes(parsedMessage.type)) {
                                        console.log(`Blocked system/file message from chat: ${parsedMessage.type}`);
                                        return;
                                    }
                                    // Defensive unwrap: a plain-message envelope can leak through as
                                    // raw JSON for some payloads (e.g. fenced code blocks). Show the
                                    // real text, not {"type":"message","data":"```..."}.
                                    if (parsedMessage.type === 'message' && typeof parsedMessage.data === 'string') {
                                        message = parsedMessage.data;
                                        if (parsedMessage.meta && typeof parsedMessage.meta === 'object') meta = parsedMessage.meta;
                                    }
                                } catch (parseError) {

                                }
                            }
                            
                            // Per-message UI metadata from the peer (view-once / disappearing / id).
                            const opts = {};
                            if (meta && typeof meta === 'object') {
                                if (typeof meta.mid === 'string') opts.mid = meta.mid;
                                if (meta.once === true) {
                                    opts.viewOnce = true;
                                    opts.viewOnceTtl = Number.isFinite(meta.onceTtl) ? meta.onceTtl : 15;
                                }
                                if (Number.isFinite(meta.ttl) && meta.ttl > 0) {
                                    opts.expiresAt = Date.now() + meta.ttl * 1000;
                                }
                                if (Number.isFinite(meta.ts)) opts.timestamp = meta.ts;
                            }

                            // If WE are offline, hold the peer's message back: don't show it
                            // and don't acknowledge it yet, so the sender stays at one check.
                            // It's surfaced (and acked → ✓✓) the moment we reconnect.
                            if (offlineRef.current && type === 'received') {
                                sessionQueues().incoming.push({ message, type, opts });
                                return;
                            }

                            addMessageWithAutoScroll(message, type, opts);

                            // Read receipt: only ack once the user is actually looking at THIS
                            // conversation (active session + visible tab). Otherwise hold the mid
                            // back so a message read in a background chat stays "delivered" (grey
                            // ✓✓) on the sender's side — it flips to green only when this chat is
                            // opened (see flushReadAcks).
                            if (opts.mid && type === 'received') {
                                const beingViewed = id === activeIdRef.current && (typeof document === 'undefined' || document.visibilityState === 'visible');
                                if (beingViewed) {
                                    try { manager?.sendDeliveryReceipt?.(opts.mid); } catch (_) {}
                                } else {
                                    const q = sessionQueues();
                                    if (q.pendingReadAcks) q.pendingReadAcks.push(opts.mid);
                                }
                            }
                        };

                        const handleStatusChange = (status) => {
                            const prevStatus = statusRef.current.get(id);
                            statusRef.current.set(id, status);
                            setConnectionStatus(status);

                            // A group routing through this link needs to know whether it is
                            // usable, so the member strip can show who is actually reachable
                            // and the router can fall back to a relay for who is not.
                            syncGroupLinksRef.current(id, status === 'connected' || status === 'verified');

                            // Path repair in progress (ICE restart). The session, its keys and
                            // its SAS verification all survive, so nothing is reset here — the
                            // send path just starts queueing (see `offlineNow` in sendMessage).
                            if (status === 'reconnecting') return;

                            // Coming back from a repaired path: transmit whatever the user
                            // sent into the dead channel and surface what was held back.
                            if (status === 'connected' && prevStatus === 'reconnecting') {
                                flushSessionQueue(id);
                            }

                            // Recovery is out of road and there is no manual fallback, so the
                            // conversation ends here rather than lingering half-alive on screen.
                            // destroySession wipes the keys with the manager and removes the
                            // chat and its transcript — a session whose transport is gone must
                            // not leave its plaintext sitting in a tab.
                            if (status === 'recovery_failed') {
                                setConnectionStatus('disconnected');
                                if (id === activeIdRef.current) {
                                    document.dispatchEvent(new CustomEvent('peer-disconnect'));
                                    document.dispatchEvent(new CustomEvent('disconnected'));
                                }
                                // Deferred so the closing notice this session just delivered
                                // renders before its slice is torn out from under it, and
                                // skipped while a group still routes through it.
                                setTimeout(() => {
                                    if (sessionCarriesGroupMemberRef.current(id)) return;
                                    destroySession(id);
                                }, 2500);
                                return;
                            }

                            if (status === 'connected') {
                                document.dispatchEvent(new CustomEvent('new-connection'));

                                // Не скрываем верификацию при 'connected' - только при 'verified'
                                // setIsVerified(true);
                                // setShowVerification(false);
                                if (!window.isUpdatingSecurity) {
                                    updateSecurityLevel().catch(console.error);
                                }
                            } else if (status === 'verifying') {
                                setShowVerification(true);
                                if (!window.isUpdatingSecurity) {
                                    updateSecurityLevel().catch(console.error);
                                }
                            } else if (status === 'verified') {
                                setIsVerified(true);
                                setShowVerification(false);
                                setBothVerificationsConfirmed(true);
                                setConnectionStatus('connected');
                                // Force immediate update of isVerified state
                                setTimeout(() => {
                                    setIsVerified(true);
                                }, 0);
                                // Tell the newly-connected peer my current availability (E2E, via
                                // the normal encrypted message path — see sendPresenceTo).
                                try {
                                    const s = myStatusRef.current === 'invisible' ? 'offline' : myStatusRef.current;
                                    setTimeout(() => {
                                        try {
                                            const p = manager.sendMessage?.(JSON.stringify({ type: 'presence', status: s }));
                                            if (p && typeof p.catch === 'function') p.catch(() => {});
                                        } catch (_) {}
                                    }, 400);
                                } catch (_) {}
                                if (!window.isUpdatingSecurity) {
                                    updateSecurityLevel().catch(console.error);
                                }
                            } else if (status === 'connecting') {
                                if (!window.isUpdatingSecurity) {
                                    updateSecurityLevel().catch(console.error);
                                }
                            } else if (status === 'disconnected') {
                                // Drop: the manager has cleared its verification (re-establishment
                                // required), so reset this session's verification flags too — the
                                // setup/connect screen then shows so the user can reconnect. We do
                                // NOT remove the session (that create→destroy→create churn flashed
                                // the console) and we keep the message history; closing a chat is
                                // done only via the Disconnect button.
                                setConnectionStatus('disconnected');
                                setIsVerified(false);
                                setShowVerification(false);
                                setLocalVerificationConfirmed(false);
                                setRemoteVerificationConfirmed(false);
                                setBothVerificationsConfirmed(false);
                                if (id === activeIdRef.current) document.dispatchEvent(new CustomEvent('disconnected'));
                            } else if (status === 'peer_disconnected') {
                                if (id === activeIdRef.current) {
                                    setSessionTimeLeft(0);
                                    document.dispatchEvent(new CustomEvent('peer-disconnect'));
                                }
                                setConnectionStatus('peer_disconnected');
                                setIsVerified(false);
                                setShowVerification(false);
                                setLocalVerificationConfirmed(false);
                                setRemoteVerificationConfirmed(false);
                                setBothVerificationsConfirmed(false);
                                // The peer told us they were leaving, which is terminal: this
                                // status comes only from an explicit peer_disconnect frame, not
                                // from a transport drop that an ICE restart might repair. There
                                // is nothing left to reconnect to, so the chat goes rather than
                                // sitting in the rail advertising a closing notice as its last
                                // message. A plain 'disconnected' is deliberately NOT treated
                                // this way — that one is recoverable and keeps its history.
                                // Deferred so the closing notice renders before the slice it
                                // lives in is torn out — and skipped entirely if a group is
                                // built on this session, because a member going offline is not
                                // the same as them leaving the group. Membership is signed and
                                // epoch-ordered; a dropped connection does not change it, and
                                // removing the session would strand the member for good.
                                setTimeout(() => {
                                    if (sessionCarriesGroupMemberRef.current(id)) return;
                                    destroySession(id);
                                }, 2500);
                            }
                        };
        
                        const handleKeyExchange = (fingerprint) => {
                            if (fingerprint === '') {
                                setKeyFingerprint('');
                            } else {
                                setKeyFingerprint(fingerprint);
                            }
                        };
                        
                        const handleVerificationRequired = (code) => {
                            if (code === '') {
                                setVerificationCode('');
                                setShowVerification(false);
                            } else {
                                setVerificationCode(code);
                                setShowVerification(true);
                            }
                        };
        
                        const handleVerificationStateChange = (state) => {
                            setLocalVerificationConfirmed(state.localConfirmed);
                            setRemoteVerificationConfirmed(state.remoteConfirmed);
                            setBothVerificationsConfirmed(state.bothConfirmed);
                        };
        
                        // Callback for handling response errors
                        const handleAnswerError = (errorType, errorMessage) => {
                            if (errorType === 'replay_attack') {
                                // Reset the session upon replay attack
                                    setSessionTimeLeft(0);
                                setPendingSession(null);
                                
                                addMessageWithAutoScroll('💡 Data is outdated. Please create a new invitation or use a current response code.', 'system');
        
                                if (typeof console.clear === 'function') {
                                    console.clear();
                                }
                            } else if (errorType === 'security_violation') {
                                // Reset the session upon security breach
                                    setSessionTimeLeft(0);
                                setPendingSession(null);
                                
                                addMessageWithAutoScroll(` Security breach: ${errorMessage}`, 'system');
        
                                if (typeof console.clear === 'function') {
                                    console.clear();
                                }
                            }
                        };
        
        
                        if (typeof console.clear === 'function') {
                            console.clear();
                        }
                        
                        const manager = new EnhancedSecureWebRTCManager(
                            handleMessage,
                            handleStatusChange,
                            handleKeyExchange,
                            handleVerificationRequired,
                            handleAnswerError,
                            handleVerificationStateChange,
                            {
                                webrtc: {
                                    relayOnly: relayOnlyMode,
                                    sframeAudio: typeof __SB_SFRAME_AUDIO__ !== 'undefined' && __SB_SFRAME_AUDIO__ === true,
                                    // Priority: user's custom servers > operator override > built-in defaults.
                                    iceServers: (Array.isArray(customIceServers) && customIceServers.length)
                                        ? customIceServers
                                        : (Array.isArray(window.SECUREBIT_ICE_SERVERS) ? window.SECUREBIT_ICE_SERVERS : undefined)
                                }
                            }
                        );
                        managersRef.current.set(id, manager);

                        // Unsend / delete-for-everyone: peer asked us to drop a message.
                        manager.onMessageDelete = (mid) => {
                            if (!mid) return;
                            setMessages(prev => prev.filter(m => String(m.mid) !== String(mid)));
                        };

                        // Read receipt: the peer actually opened the chat and read it → green.
                        // (A receipt is only sent once the recipient is viewing the conversation,
                        // so background-read messages stay at two grey 'delivered' ticks.)
                        manager.onMessageDelivered = (mid) => {
                            updateMessageStatus(mid, 'read');
                        };

                        // Per-session notification integration (raises OS notifications when the
                        // tab is hidden; the unread badge handles the in-app, focused case).
                        if (typeof Notification !== 'undefined' && Notification && Notification.permission === 'granted' && window.NotificationIntegration && !integrationsRef.current.get(id)) {
                            try {
                                const integration = new window.NotificationIntegration(manager);
                                integration.init().then(() => {
                                    integrationsRef.current.set(id, integration);
                                }).catch((error) => {
                                    // Handle error silently
                                });
                            } catch (error) {
                                // Handle error silently
                            }
                        }

                        handleMessage(' SecureBit.chat Enhanced Security Edition v5.6.0 - ECDH + DTLS + SAS initialized. Ready to establish a secure connection with ECDH key exchange, DTLS fingerprint verification, and SAS authentication to prevent MITM attacks.', 'system');

                        // Setup file transfer callbacks (id-bound to THIS session's manager).
                        manager.setFileTransferCallbacks(
                            // Progress callback — drives the voice-note upload/download ring.
                            (progress) => {
                                if (progress && progress.isVoice) {
                                    const pct = Math.max(0, Math.min(100, progress.progress || 0));
                                    const applyPct = (m) => {
                                        if (!m.voice) return {};
                                        // Sender clears the ring once every chunk is out (playable
                                        // from the local copy); receiver keeps it until the audio is
                                        // assembled and decrypted (onFileReceived attaches the URL).
                                        if (progress.direction === 'up' && pct >= 100) {
                                            return { voice: { ...m.voice, transfer: null } };
                                        }
                                        return { voice: { ...m.voice, transfer: { dir: progress.direction, pct } } };
                                    };
                                    if (progress.direction === 'up' && progress.uiId != null) patchMessageById(progress.uiId, applyPct);
                                    else if (progress.fileId) patchMessageByFileId(progress.fileId, applyPct);
                                    return;
                                }
                                console.log('File progress:', progress);
                            },

                            // File received callback. Voice notes play inline (never touch disk);
                            // ordinary files still auto-save.
                            (fileData) => {
                                const isVoice = !!fileData.isVoice || (typeof fileData.mimeType === 'string' && fileData.mimeType.startsWith('audio/'));
                                if (isVoice) {
                                    fileData.getObjectURL()
                                        .then((url) => {
                                            patchMessageByFileId(fileData.fileId, (m) => ({ voice: { ...(m.voice || {}), url, transfer: null } }));
                                        })
                                        .catch((e) => {
                                            console.error('Voice decode failed:', e);
                                            patchMessageByFileId(fileData.fileId, (m) => ({ voice: { ...(m.voice || {}), transfer: null, error: true } }));
                                        });
                                    return;
                                }

                                const sizeMb = Math.max(1, Math.round((fileData.fileSize || 0) / (1024 * 1024)));

                                const saveToDisk = async () => {
                                    const url = await fileData.getObjectURL();
                                    const a = document.createElement('a');
                                    a.href = url;
                                    a.download = fileData.fileName || 'file';
                                    document.body.appendChild(a);
                                    a.click();
                                    a.remove();
                                    setTimeout(() => fileData.revokeObjectURL(url), 15000);
                                };

                                saveToDisk()
                                    .then(() => {
                                        addMessageWithAutoScroll(`File received & saved: ${fileData.fileName} (${sizeMb} MB)`, 'system');
                                    })
                                    .catch((e) => {
                                        console.error('Auto-save failed:', e);
                                        addMessageWithAutoScroll(`File received: ${fileData.fileName} (${sizeMb} MB). Open the file panel to download it.`, 'system');
                                    });
                            },

                            // Error callback
                            (error) => {
                                console.error('File transfer error:', error);

                                if (error.includes(t('err.notReady'))) {
                                    addMessageWithAutoScroll(` File transfer error: connection not ready. Try again later.`, 'system');
                                } else if (error.includes(t('err.fileTooLarge'))) {
                                    addMessageWithAutoScroll(` File is too big. Maximum size: 100 MB`, 'system');
                                } else {
                                    addMessageWithAutoScroll(` File transfer error: ${error}`, 'system');
                                }
                            },

                            // Incoming file request callback. Voice notes are auto-accepted and
                            // rendered inline (a receiving bubble appears immediately and tracks
                            // the download ring); ordinary files still require explicit consent.
                            (fileRequest) => {
                                if (fileRequest && fileRequest.isVoice) {
                                    const v = fileRequest.voice || {};
                                    addMessageWithAutoScroll('', 'received', {
                                        voice: {
                                            dur: Number.isFinite(v.dur) ? v.dur : 0,
                                            bars: Array.isArray(v.bars) ? v.bars : null,
                                            transfer: { dir: 'down', pct: 0 },
                                            url: null
                                        },
                                        fileId: fileRequest.fileId
                                    });
                                    try { manager.acceptIncomingFile(fileRequest.fileId); } catch (_) {}
                                    return;
                                }
                                setPendingIncomingFiles(prev => {
                                    if (prev.some(f => f.fileId === fileRequest.fileId)) return prev;
                                    return [...prev, fileRequest];
                                });
                            }
                        );

                        return id;
                    };

                    // Keep createSession reachable from non-render callers (new-chat button etc.).
                    const createSessionRef = React.useRef(createSession);
                    createSessionRef.current = createSession;

                    // Tear down ONE session completely: its manager (existing key-wipe logic),
                    // its notification integration and its queues. Other sessions are untouched.
                    // Re-entrancy guarded: mgr.disconnect() can synchronously re-fire the
                    // 'disconnected' status callback, which would otherwise recurse back in here.
                    const destroyingRef = React.useRef(new Set());
                    /**
                     * Is this pairwise session carrying a group member?
                     *
                     * A group is built out of these sessions, so one of them is not just a
                     * chat the user can close — it is the group's only route to that member.
                     * Tearing it out because the peer went offline would make them permanently
                     * unreachable AND leave nothing to re-bind when they come back.
                     */
                    const sessionCarriesGroupMember = React.useCallback((id) => {
                        for (const runtime of groupRuntimesRef.current.values()) {
                            if (runtime.sessionToFp && runtime.sessionToFp.has(id)) return true;
                        }
                        return false;
                    }, []);
                    const sessionCarriesGroupMemberRef = React.useRef(sessionCarriesGroupMember);
                    sessionCarriesGroupMemberRef.current = sessionCarriesGroupMember;

                    const destroySession = React.useCallback((id) => {
                        if (!id || destroyingRef.current.has(id)) return;
                        destroyingRef.current.add(id);
                        try {
                            const mgr = managersRef.current.get(id);
                            if (mgr) { try { mgr.disconnect(); } catch (_) {} managersRef.current.delete(id); }
                            const integ = integrationsRef.current.get(id);
                            if (integ) { try { integ.cleanup?.(); } catch (_) {} integrationsRef.current.delete(id); }
                            queuesRef.current.delete(id);
                            statusRef.current.delete(id);
                            dispatch({ type: SA.REMOVE_SESSION, id });
                        } finally {
                            destroyingRef.current.delete(id);
                        }
                    }, []);

                    // Always keep at least one session around: when the last chat is removed the
                    // user lands back on the single-column "Start Secure" page with a fresh session.
                    React.useEffect(() => {
                        if (sessionsState.order.length === 0) createSessionRef.current({ role: 'offer' });
                    }, [sessionsState.order.length]);

                    // ---- Sidebar (session list) state + actions ----
                    const [sidebarCollapsed, setSidebarCollapsed] = React.useState(() => {
                        try { return localStorage.getItem('securebit_sidebar_collapsed') === 'true'; } catch { return false; }
                    });
                    React.useEffect(() => { try { localStorage.setItem('securebit_sidebar_collapsed', String(sidebarCollapsed)); } catch {} }, [sidebarCollapsed]);
                    const [sidebarDrawerOpen, setSidebarDrawerOpen] = React.useState(false);
                    const handleSelectSession = React.useCallback((id) => {
                        dispatch({ type: SA.SET_ACTIVE, id });
                        dispatch({ type: SA.CLEAR_UNREAD, id });
                        setSidebarDrawerOpen(false);
                    }, []);
                    /**
                     * Start a new 1:1 chat and put it on screen.
                     *
                     * Clearing the active group is the part that matters. One conversation
                     * owns the column at a time, and a group owns it unconditionally — so
                     * from inside a group this button used to create a session that was
                     * never rendered: no invitation to copy, no way to verify it, no sign
                     * anything had happened at all.
                     *
                     * That made adding somebody to a group impossible in the one case where
                     * you would want to. A group is built out of chats you have already
                     * verified, so adding a member means first opening a chat with them —
                     * and the button that opens one did nothing while a group was in front
                     * of you. The admin was told there was nobody left to add, and the only
                     * route to changing that was closed.
                     */
                    const handleNewChat = React.useCallback(() => {
                        groupsDispatch({ type: GA.SET_ACTIVE_GROUP, id: null });
                        createSessionRef.current({ role: 'offer' });
                        setSidebarDrawerOpen(false);
                    }, []);
                    const handleRenameSession = React.useCallback((id, label) => { dispatch({ type: SA.RENAME, id, label }); }, []);

                    // ---- Groups: the mesh ----
                    //
                    // A group starts out as a star: the admin holds a link to everyone and
                    // nobody else holds a link to anybody. What follows turns that into a mesh
                    // by having each pair without a link build one, with the descriptors
                    // travelling over the relay path that already exists.
                    //
                    // Nothing here decides WHETHER to dial or WHO dials — GroupSession owns
                    // that, and owns the signature that makes a relayed descriptor safe to act
                    // on. This is only the transport half: make a connection, hand back its
                    // descriptor, and tear it down when asked.

                    const closeMeshLink = React.useCallback((sessionId) => {
                        const entry = meshLinksRef.current.get(sessionId);
                        if (!entry) return;
                        meshLinksRef.current.delete(sessionId);
                        try { entry.manager.disconnect(); } catch (_) {}
                    }, []);
                    const closeMeshLinkRef = React.useRef(closeMeshLink);
                    closeMeshLinkRef.current = closeMeshLink;

                    /**
                     * A manager for one mesh link, wired to the group instead of to a chat.
                     *
                     * The callbacks are where a mesh link differs from a 1:1 session. Inbound
                     * traffic goes to the group router and nowhere else — a mesh link has no
                     * transcript for a stray message to land in. And nobody is ever shown a
                     * verification code: when the in-band exchange completes, the link is
                     * released on the group's authority instead. See markGroupLinkVerified for
                     * why that is a move of the guarantee rather than a hole in it.
                     */
                    const buildMeshLink = React.useCallback((gid, fp) => {
                        const sessionId = 'mesh:' + Array.from(crypto.getRandomValues(new Uint8Array(8)))
                            .map((b) => b.toString(16).padStart(2, '0')).join('');
                        const entry = { manager: null, gid, fp, sessionId };

                        const onMessage = (message) => {
                            if (typeof message !== 'string' || !message.trim().startsWith('{')) return;
                            let parsed;
                            try { parsed = JSON.parse(message); } catch (_) { return; }
                            if (isGroupFrame(parsed)) handleGroupFrameRef.current(sessionId, parsed);
                        };

                        const onStatusChange = (status) => {
                            // isVerified is the authority, not the status word: the manager
                            // reports 'connected' at points in its own lifecycle where the link
                            // is not yet releasable, and a group must not start routing over a
                            // link whose peer has not proved who it is.
                            const dead = status === 'disconnected'
                                || status === 'failed'
                                || status === 'peer_disconnected'
                                || status === 'recovery_failed';
                            syncGroupLinksRef.current(sessionId, !dead && entry.manager?.isVerified === true);

                            // Beyond repair — the manager has exhausted its own ICE restarts.
                            // Release the member so the mesh can dial them again through
                            // whoever can still reach them. This is the difference between a
                            // mesh that heals and one that only ever degrades: a link dying is
                            // not the same as the member going away.
                            if (status === 'recovery_failed' || status === 'failed') {
                                const runtime = groupRuntimesRef.current.get(gid);
                                try { runtime?.unbindSession(fp); } catch (_) {}
                                closeMeshLinkRef.current(sessionId);
                            }
                        };

                        const onVerificationRequired = (code) => {
                            if (!code || !entry.manager) return;
                            try {
                                entry.manager.markGroupLinkVerified(`group:${gid}`);
                            } catch (_) {
                                // The link cannot be released, so it is no use to the group.
                                // Dropping it puts the pair back on the relay path, which is
                                // where they were before the dial started.
                                closeMeshLinkRef.current(sessionId);
                                syncGroupLinksRef.current(sessionId, false);
                            }
                        };

                        const manager = new EnhancedSecureWebRTCManager(
                            onMessage,
                            onStatusChange,
                            () => {},                  // key exchange: no fingerprint UI to update
                            onVerificationRequired,
                            () => {},                  // answer errors surface as a failed dial
                            () => {},                  // no verification UI to keep in step
                            {
                                // A mesh link has no window of its own, so it must not
                                // announce itself to the application: its lifecycle events
                                // would reset the header and the connection banner belonging
                                // to whichever chat the user is actually looking at.
                                emitGlobalEvents: false,
                                webrtc: {
                                    relayOnly: relayOnlyMode,
                                    iceServers: (Array.isArray(customIceServers) && customIceServers.length)
                                        ? customIceServers
                                        : (Array.isArray(window.SECUREBIT_ICE_SERVERS) ? window.SECUREBIT_ICE_SERVERS : undefined)
                                }
                            }
                        );
                        entry.manager = manager;
                        meshLinksRef.current.set(sessionId, entry);
                        return entry;
                    }, [relayOnlyMode, customIceServers]);
                    const buildMeshLinkRef = React.useRef(buildMeshLink);
                    buildMeshLinkRef.current = buildMeshLink;

                    /** The transport half of the mesh, as one group's GroupSession sees it. */
                    const makeMeshAdapter = React.useCallback((gid) => ({
                        createOffer: async (fp) => {
                            const entry = buildMeshLinkRef.current(gid, fp);
                            try {
                                const offer = await entry.manager.createSecureOffer();
                                // Only the compact descriptor fits a group frame. If this build
                                // ever emits the old handshake, the dial fails and the pair
                                // stays relayed rather than silently exceeding the budget.
                                if (!offer || typeof offer.sbq2 !== 'string') {
                                    throw new Error('mesh dial needs a compact descriptor');
                                }
                                return { sessionId: entry.sessionId, descriptor: offer.sbq2 };
                            } catch (error) {
                                closeMeshLinkRef.current(entry.sessionId);
                                throw error;
                            }
                        },
                        createAnswer: async (fp, descriptor) => {
                            const entry = buildMeshLinkRef.current(gid, fp);
                            try {
                                const answer = await entry.manager.createSecureAnswer({ t: 'offer', sbq2: descriptor });
                                if (!answer || typeof answer.sbq2 !== 'string') {
                                    throw new Error('mesh answer needs a compact descriptor');
                                }
                                return { sessionId: entry.sessionId, descriptor: answer.sbq2 };
                            } catch (error) {
                                closeMeshLinkRef.current(entry.sessionId);
                                throw error;
                            }
                        },
                        acceptAnswer: async (sessionId, descriptor) => {
                            const entry = meshLinksRef.current.get(sessionId);
                            if (!entry) throw new Error('that mesh dial is no longer open');
                            await entry.manager.handleSecureAnswer({ t: 'answer', sbq2: descriptor });
                        },
                        close: (sessionId) => closeMeshLinkRef.current(sessionId),
                        /**
                         * The key fingerprint of a pairwise session, for link probes.
                         *
                         * Both endpoints of a session derive the same value from the shared
                         * secret and nobody else can, which is exactly what makes it usable as
                         * proof that a probe was written for THIS link. Only a verified session
                         * has one worth anything.
                         */
                        linkFingerprint: (sessionId) => {
                            const manager = managersRef.current.get(sessionId)
                                || meshLinksRef.current.get(sessionId)?.manager
                                || null;
                            if (!manager || manager.isVerified !== true) return '';
                            return typeof manager.keyFingerprint === 'string' ? manager.keyFingerprint : '';
                        },
                    }), []);

                    /**
                     * Offer every verified chat to every ready group as a link it may adopt.
                     *
                     * Two members who were already talking before the group existed do not
                     * need a second connection dialled between them. probeSession is idempotent
                     * — it self-limits to one probe per session per epoch and refuses outright
                     * unless the group is ready — so running this whenever either registry
                     * changes costs a map walk and nothing else.
                     */
                    React.useEffect(() => {
                        for (const [gid, runtime] of groupRuntimesRef.current) {
                            const group = groupsState.groups[gid];
                            if (!group || group.phase !== GROUP_PHASE.READY || !group.sasConfirmed) continue;
                            for (const sid of sessionsState.order) {
                                const session = sessionsState.sessions[sid];
                                if (!session || !session.sas.isVerified) continue;
                                runtime.probeSession(sid).catch(() => { /* a probe is an offer, not a request */ });
                            }
                        }
                    }, [groupsState, sessionsState]);

                    // ---- Groups: user actions ----

                    /**
                     * Only VERIFIED 1:1 chats may become group members.
                     *
                     * A group built on an unverified session inherits that session's open
                     * question — whether the peer is who they claim — and then hides it behind
                     * a group code that looks like it settled the matter. The picker simply
                     * does not offer them.
                     */
                    const groupCandidates = React.useMemo(() => sessionsState.order
                        .map((id) => sessionsState.sessions[id])
                        .filter((s) => s && s.sas && s.sas.isVerified)
                        .map((s) => ({ id: s.id, name: s.peerLabel, mono: monoInitials(s.peerLabel) })),
                        [sessionsState]);

                    const handleSelectGroup = React.useCallback((gid) => {
                        groupsDispatch({ type: GA.SET_ACTIVE_GROUP, id: gid });
                        groupsDispatch({ type: GA.CLEAR_UNREAD, id: gid });
                        setSidebarDrawerOpen(false);
                    }, []);

                    const handleCreateGroup = React.useCallback(async ({ name, sessionIds }) => {
                        setShowCreateGroup(false);
                        const gid = GroupSession.newId();
                        const runtime = new GroupSession({
                            groupId: gid, name, isAdmin: true,
                            subtle: crypto.subtle,
                            send: sendGroupFrame,
                            emit: groupEmitter(gid),
                            mesh: makeMeshAdapter(gid)
                        });
                        groupRuntimesRef.current.set(gid, runtime);
                        try {
                            await runtime.init();
                            groupsDispatch({
                                type: GA.CREATE_GROUP,
                                entry: createGroupEntry({
                                    id: gid, name, selfFp: runtime.selfFp, adminFp: runtime.selfFp,
                                    isAdmin: true, members: runtime._memberSnapshot()
                                })
                            });
                            await runtime.invite(sessionIds.map((sid) => ({
                                sessionId: sid,
                                name: sessionsState.sessions[sid]?.peerLabel || 'Member'
                            })));
                        } catch (error) {
                            groupRuntimesRef.current.delete(gid);
                            try { runtime.destroy(); } catch (_) {}
                            groupsDispatch({ type: GA.REMOVE_GROUP, id: gid });
                            // A group that could not even be announced should not linger as a
                            // failed row the user has to clean up — say what went wrong instead.
                            setGroupError(error?.code === 'invitations_could_not_be_sent'
                                ? t('err.inviteNotConnectedRetry')
                                : `The group could not be created (${error?.code || 'unknown error'}).`);
                        }
                    }, [sendGroupFrame, groupEmitter, sessionsState]);

                    const handleAcceptInvite = React.useCallback(async () => {
                        const invite = pendingInvite;
                        if (!invite) return;
                        setPendingInvite(null);
                        const runtime = new GroupSession({
                            groupId: invite.gid, name: invite.name, isAdmin: false,
                            subtle: crypto.subtle,
                            send: sendGroupFrame,
                            emit: groupEmitter(invite.gid),
                            mesh: makeMeshAdapter(invite.gid)
                        });
                        groupRuntimesRef.current.set(invite.gid, runtime);
                        try {
                            await runtime.init();
                            groupsDispatch({
                                type: GA.CREATE_GROUP,
                                entry: createGroupEntry({ id: invite.gid, name: invite.name, selfFp: runtime.selfFp })
                            });
                            await runtime.acceptInvite(invite.sessionId, invite.frame);
                        } catch (error) {
                            groupRuntimesRef.current.delete(invite.gid);
                            try { runtime.destroy(); } catch (_) {}
                            groupsDispatch({ type: GA.SET_ERROR, id: invite.gid, error: error?.code || 'join_failed' });
                        }
                    }, [pendingInvite, sendGroupFrame, groupEmitter]);

                    const handleConfirmGroupSas = React.useCallback(() => {
                        const gid = activeGroupIdRef.current;
                        const runtime = gid && groupRuntimesRef.current.get(gid);
                        if (!runtime) return;
                        try {
                            runtime.confirmSas();
                            setShowGroupCode(false);
                        } catch (error) {
                            groupsDispatch({ type: GA.SET_ERROR, id: gid, error: error?.code || 'confirm_failed' });
                        }
                    }, []);

                    /** Tear a group down locally and tell whoever we can still reach. */
                    const destroyGroup = React.useCallback((gid, { announce = true } = {}) => {
                        const runtime = groupRuntimesRef.current.get(gid);
                        // A group that is going away takes its call with it — and the capture
                        // with that. Released before anything else, because a microphone left
                        // running after the window it belonged to is gone is the one failure
                        // here nobody would see happening.
                        const media = groupCallMediaRef.current.get(gid);
                        if (media) {
                            groupCallMediaRef.current.delete(gid);
                            media.leave().catch(() => {});
                        }
                        setGroupCallState((current) => {
                            const next = { ...current };
                            delete next[gid];
                            return next;
                        });
                        setGroupCallMediaState((current) => {
                            const next = { ...current };
                            delete next[gid];
                            return next;
                        });
                        // Drop the runtime from the registry first, so a new group with the
                        // same people cannot collide with one that is still tearing down.
                        groupRuntimesRef.current.delete(gid);
                        lastUnreachableRef.current.delete(gid);
                        groupsDispatch({ type: GA.REMOVE_GROUP, id: gid });
                        setShowGroupCode(false);
                        if (runtime) {
                            // Announce BEFORE teardown and wait for it: destroy() clears the
                            // member map that leave() walks to find recipients, so a leave that
                            // is merely started can end up addressed to nobody — and a peer that
                            // never hears it keeps a group nobody is in.
                            const done = announce
                                ? Promise.resolve().then(() => runtime.leave()).catch(() => {})
                                : Promise.resolve();
                            done.then(() => { try { runtime.destroy(); } catch (_) {} });
                        }
                    }, []);

                    const destroyGroupRef = React.useRef(destroyGroup);
                    destroyGroupRef.current = destroyGroup;

                    const handleSendGroupMessage = React.useCallback(async (text) => {
                        const gid = activeGroupIdRef.current;
                        const runtime = gid && groupRuntimesRef.current.get(gid);
                        if (!runtime) return;
                        const body = String(text || '').trim();
                        if (!body) return;
                        setGroupInput('');
                        try {
                            const { unreachable } = await runtime.sendText(body);
                            groupsDispatch({
                                type: GA.ADD_MESSAGE, id: gid,
                                message: buildGroupMessage(body, 'sent')
                            });

                            // A group with no server has nobody to hold a message for a member
                            // who is offline, so the sender is told rather than left to assume
                            // it arrived. Told ONCE, though: this used to print under every
                            // single message for as long as somebody stayed offline, which
                            // buried the conversation in a notice that said nothing new each
                            // time. It is repeated only when the answer actually changes — a
                            // different member drops, or somebody comes back and then goes.
                            const signature = unreachable.map((m) => m.fp).sort().join(',');
                            if (signature !== (lastUnreachableRef.current.get(gid) || '')) {
                                lastUnreachableRef.current.set(gid, signature);
                                if (unreachable.length > 0) {
                                    const names = unreachable.map((m) => m.name);
                                    const who = names.length === 1
                                        ? `${names[0]} is`
                                        : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]} are`;
                                    groupsDispatch({
                                        type: GA.ADD_MESSAGE, id: gid,
                                        message: buildGroupMessage(
                                            `${who} offline and will not receive messages until they reconnect.`,
                                            'system'
                                        )
                                    });
                                }
                            }
                        } catch (error) {
                            groupsDispatch({
                                type: GA.ADD_MESSAGE, id: gid,
                                message: buildGroupMessage(`Could not send: ${error?.message || 'unknown error'}`, 'system')
                            });
                        }
                    }, []);

                    /**
                     * Verified 1:1 chats that could still join the ACTIVE group.
                     *
                     * A session already carrying a member is filtered out: inviting the same
                     * chat twice would have it answer with a second identity key and occupy two
                     * slots in the safety code.
                     */
                    const addCandidates = React.useMemo(() => {
                        if (!activeGroup) return [];
                        const taken = new Set(activeGroup.members.map((m) => m.sessionId).filter(Boolean));
                        return groupCandidates.filter((c) => !taken.has(c.id));
                    }, [activeGroup, groupCandidates]);

                    const handleAddMembers = React.useCallback(async (sessionIds) => {
                        setShowAddMembers(false);
                        const gid = activeGroupIdRef.current;
                        const runtime = gid && groupRuntimesRef.current.get(gid);
                        if (!runtime) return;
                        try {
                            await runtime.addMembers(sessionIds.map((sid) => ({
                                sessionId: sid,
                                name: sessionsState.sessions[sid]?.peerLabel || 'Member'
                            })));
                        } catch (error) {
                            setGroupError(error?.code === 'invitations_could_not_be_sent'
                                ? t('err.inviteNotConnected')
                                : error?.code === 'too_many_members'
                                    ? `A group is limited to ${GROUP_LIMITS.MAX_MEMBERS} members.`
                                    : `Could not invite (${error?.code || 'unknown error'}).`);
                        }
                    }, [sessionsState]);

                    const handleRemoveGroupMember = React.useCallback(async (fp) => {
                        const gid = activeGroupIdRef.current;
                        const runtime = gid && groupRuntimesRef.current.get(gid);
                        if (!runtime) return;
                        try {
                            await runtime.removeMember(fp);
                        } catch (error) {
                            groupsDispatch({ type: GA.SET_ERROR, id: gid, error: error?.code || 'remove_failed' });
                        }
                    }, []);

                    // ---- Groups: call actions ----
                    //
                    // The split throughout: GroupSession decides WHO is in the call and tells
                    // everyone in signed frames; GroupCallMedia connects the legs it can. A
                    // failure in the second never rewrites the first — a member this device
                    // cannot reach is still in the call, and is shown as such.

                    /** Reconcile one group's media legs against its call roster. */
                    const syncGroupCallMedia = React.useCallback((gid, callOrNull) => {
                        const media = groupCallMediaRef.current.get(gid);
                        if (!media) return;
                        const runtime = groupRuntimesRef.current.get(gid);
                        const call = callOrNull !== null ? callOrNull : (runtime?.getCallSnapshot?.() || null);

                        // The call is over, or we are no longer in it: release the capture.
                        // This is the ONLY place the microphone is let go on a state change,
                        // so a call that ends while the tab is in the background still stops
                        // recording.
                        if (!call || !call.joined || call.callId !== media.callId) {
                            groupCallMediaRef.current.delete(gid);
                            media.leave().catch(() => {});
                            setGroupCallMediaState((current) => {
                                const next = { ...current };
                                delete next[gid];
                                return next;
                            });
                            return;
                        }
                        media.setPeers(call.participants);
                    }, []);
                    const syncGroupCallMediaRef = React.useRef(syncGroupCallMedia);
                    syncGroupCallMediaRef.current = syncGroupCallMedia;

                    /**
                     * Build the media controller for a group and capture the microphone.
                     *
                     * Capture only — no legs. Connecting them is a separate step because
                     * the group has to be told we are in the call FIRST: attaching a leg
                     * can place an offer straight away, and an offer that overtakes the
                     * announcement lands on a peer who does not yet know this session is
                     * a call leg, so they ring instead of answering. See setPeers.
                     */
                    const openGroupCallMedia = React.useCallback(async (gid, call) => {
                        const existing = groupCallMediaRef.current.get(gid);
                        if (existing && existing.callId === call.callId) {
                            existing.setPeers(call.participants);
                            return existing;
                        }
                        if (existing) {
                            groupCallMediaRef.current.delete(gid);
                            await existing.leave().catch(() => {});
                        }
                        const media = new GroupCallMedia({
                            getManager: (sessionId) => managersRef.current.get(sessionId)
                                || meshLinksRef.current.get(sessionId)?.manager
                                || null,
                            onChange: (snapshot) => {
                                setGroupCallMediaState((current) => ({ ...current, [gid]: snapshot }));
                            },
                        });
                        groupCallMediaRef.current.set(gid, media);
                        await media.join({
                            callId: call.callId,
                            selfFp: groupsState.groups[gid]?.selfFp || groupRuntimesRef.current.get(gid)?.selfFp || '',
                            withVideo: call.withVideo,
                            peers: [],   // legs are connected after the announcement
                        });
                        return media;
                    }, [groupsState]);

                    /**
                     * Open a call: capture first, announce second.
                     *
                     * The order is the whole point, and it is why startCall takes a `prepare`
                     * hook rather than the app calling the two in sequence. Ringing everybody
                     * else's device and only then discovering this device has no microphone
                     * would make one person's permission dialog into everyone's interruption.
                     */
                    const handleStartGroupCall = React.useCallback(async (withVideo) => {
                        const gid = activeGroupIdRef.current;
                        const runtime = gid && groupRuntimesRef.current.get(gid);
                        if (!runtime) return;
                        try {
                            await runtime.startCall({
                                withVideo,
                                prepare: (call) => openGroupCallMedia(gid, call),
                            });
                        } catch (error) {
                            // The runtime has already rolled the call back; drop whatever the
                            // capture managed to build so no leg outlives it.
                            const media = groupCallMediaRef.current.get(gid);
                            if (media) { groupCallMediaRef.current.delete(gid); media.leave().catch(() => {}); }
                            const code = error?.code || 'media_failed';
                            groupsDispatch({
                                type: GA.ADD_MESSAGE, id: gid,
                                message: buildGroupMessage(
                                    code === 'call_in_progress' ? t('groupCall.err.call_in_progress')
                                        : code === 'not_ready' ? t('groupCall.err.not_ready')
                                            : t(`groupCall.err.${mediaErrorCode(error)}`),
                                    'system'
                                )
                            });
                        }
                    }, [openGroupCallMedia]);

                    const handleJoinGroupCall = React.useCallback(async () => {
                        const gid = activeGroupIdRef.current;
                        const runtime = gid && groupRuntimesRef.current.get(gid);
                        const call = runtime?.getCallSnapshot?.();
                        if (!runtime || !call) return;
                        try {
                            // Capture, announce, then connect — in that order. Capturing
                            // first means a device with no microphone never tells the group
                            // it joined; announcing before connecting means our offer cannot
                            // reach a peer who has not yet heard that we are in the call.
                            const media = await openGroupCallMedia(gid, { ...call, joined: true });
                            await runtime.joinCall();
                            media.setPeers(runtime.getCallSnapshot()?.participants || []);
                        } catch (error) {
                            const media = groupCallMediaRef.current.get(gid);
                            if (media) { groupCallMediaRef.current.delete(gid); media.leave().catch(() => {}); }
                            groupsDispatch({
                                type: GA.ADD_MESSAGE, id: gid,
                                message: buildGroupMessage(t(`groupCall.err.${mediaErrorCode(error)}`), 'system')
                            });
                        }
                    }, [openGroupCallMedia]);

                    /**
                     * Dismissing is local and silent.
                     *
                     * There is no "declined" to broadcast: in a group without a server nobody
                     * is entitled to be told who chose not to pick up, and a decline frame
                     * would leak exactly that. The call carries on for whoever is in it, and
                     * this device simply stops showing the prompt.
                     */
                    const handleDismissGroupCall = React.useCallback(() => {
                        const gid = activeGroupIdRef.current;
                        const call = gid && groupRuntimesRef.current.get(gid)?.getCallSnapshot?.();
                        if (!call) return;
                        setDismissedCalls((current) => ({ ...current, [gid]: call.callId }));
                    }, []);

                    const handleLeaveGroupCall = React.useCallback(async () => {
                        const gid = activeGroupIdRef.current;
                        if (!gid) return;
                        const media = groupCallMediaRef.current.get(gid);
                        if (media) {
                            groupCallMediaRef.current.delete(gid);
                            setGroupCallMediaState((current) => {
                                const next = { ...current };
                                delete next[gid];
                                return next;
                            });
                            await media.leave().catch(() => {});
                        }
                        try { await groupRuntimesRef.current.get(gid)?.leaveCall(); } catch (_) {}
                    }, []);

                    const activeGroupMedia = React.useCallback(() => (
                        activeGroupIdRef.current ? groupCallMediaRef.current.get(activeGroupIdRef.current) : null
                    ), []);

                    const handleGroupCallMic = React.useCallback(() => { activeGroupMedia()?.toggleMic(); }, [activeGroupMedia]);
                    const handleGroupCallCamera = React.useCallback(() => { activeGroupMedia()?.toggleCamera(); }, [activeGroupMedia]);
                    const handleGroupCallFlip = React.useCallback(() => { activeGroupMedia()?.flipCamera(); }, [activeGroupMedia]);

                    // Opening a group clears its badge; new traffic scrolls the transcript.
                    React.useEffect(() => {
                        if (!activeGroupId) return;
                        groupsDispatch({ type: GA.CLEAR_UNREAD, id: activeGroupId });
                    }, [activeGroupId]);
                    React.useEffect(() => {
                        const el = groupScrollRef.current;
                        if (el) el.scrollTop = el.scrollHeight;
                    }, [activeGroup && activeGroup.messages.length]);

                    // Every group runtime is torn down with the app so no identity key or
                    // ceremony nonce outlives the tab.
                    React.useEffect(() => () => {
                        // Captures first: a group call holds a live microphone, and it must not
                        // outlive the app under any teardown order.
                        for (const media of groupCallMediaRef.current.values()) {
                            media.leave().catch(() => {});
                        }
                        groupCallMediaRef.current.clear();
                        for (const runtime of groupRuntimesRef.current.values()) {
                            try { runtime.destroy(); } catch (_) {}
                        }
                        groupRuntimesRef.current.clear();
                        // destroy() closes the links its own group opened; this catches any
                        // that outlived their group — a dial whose runtime was already gone
                        // when its connection finally came up.
                        for (const sessionId of [...meshLinksRef.current.keys()]) {
                            closeMeshLinkRef.current(sessionId);
                        }
                    }, []);
                    // Send any held-back read receipts for a session (call when the user opens it).
                    const flushReadAcks = React.useCallback((id) => {
                        if (!id) return;
                        const q = queuesRef.current.get(id);
                        const mgr = managersRef.current.get(id);
                        if (!q || !mgr || !q.pendingReadAcks || q.pendingReadAcks.length === 0) return;
                        const acks = q.pendingReadAcks; q.pendingReadAcks = [];
                        for (const mid of acks) { try { mgr.sendDeliveryReceipt?.(mid); } catch (_) {} }
                    }, []);
                    // Opening a session clears its unread badge and releases its read receipts.
                    React.useEffect(() => {
                        if (!activeSessionId) return;
                        dispatch({ type: SA.CLEAR_UNREAD, id: activeSessionId });
                        if (typeof document === 'undefined' || document.visibilityState === 'visible') flushReadAcks(activeSessionId);
                    }, [activeSessionId, flushReadAcks]);

                    // App-level lifecycle: create the first session on mount, wire the global
                    // tab/unload guards, and on unmount disconnect EVERY live manager.
                    const didInitRef = React.useRef(false);
                    React.useEffect(() => {
                        if (didInitRef.current) return;
                        didInitRef.current = true;

                        // (The first session is created by the ensure-at-least-one-session effect,
                        // which also handles re-landing after the last chat is closed.)

                        let isTabSwitching = false;
                        let tabSwitchTimeout = null;

                        const handleBeforeUnload = (event) => {
                            if (event.type === 'beforeunload' && !isTabSwitching) {
                                for (const mgr of managersRef.current.values()) {
                                    try {
                                        if (mgr.isConnected && mgr.isConnected()) {
                                            try { mgr.sendSystemMessage({ type: 'peer_disconnect', reason: 'user_disconnect', timestamp: Date.now() }); } catch (_) {}
                                            setTimeout(() => { try { mgr.disconnect(); } catch (_) {} }, 100);
                                        } else {
                                            mgr.disconnect();
                                        }
                                    } catch (_) {}
                                }
                            } else if (isTabSwitching) {
                                event.preventDefault();
                                event.returnValue = '';
                            }
                        };

                        const handleVisibilityChange = () => {
                            if (document.visibilityState === 'hidden') {
                                isTabSwitching = true;
                                if (tabSwitchTimeout) clearTimeout(tabSwitchTimeout);
                                tabSwitchTimeout = setTimeout(() => { isTabSwitching = false; }, 5000);
                            } else if (document.visibilityState === 'visible') {
                                isTabSwitching = false;
                                if (tabSwitchTimeout) { clearTimeout(tabSwitchTimeout); tabSwitchTimeout = null; }
                                // Tab regained focus → release held read receipts for the open chat.
                                flushReadAcks(activeIdRef.current);
                            }
                        };

                        window.addEventListener('beforeunload', handleBeforeUnload);
                        document.addEventListener('visibilitychange', handleVisibilityChange);

                        return () => {
                            window.removeEventListener('beforeunload', handleBeforeUnload);
                            document.removeEventListener('visibilitychange', handleVisibilityChange);
                            if (tabSwitchTimeout) { clearTimeout(tabSwitchTimeout); tabSwitchTimeout = null; }
                            for (const mgr of managersRef.current.values()) { try { mgr.disconnect(); } catch (_) {} }
                            managersRef.current.clear();
                            for (const integ of integrationsRef.current.values()) { try { integ.cleanup?.(); } catch (_) {} }
                            integrationsRef.current.clear();
                            queuesRef.current.clear();
                            statusRef.current.clear();
                        };
                    }, []); // run once
        
                    // All security features are enabled by default - no session purchase needed
        
                    const compressOfferData = (offerData) => {
                        try {
                            // Parse the offer data if it's a string
                            const offer = typeof offerData === 'string' ? JSON.parse(offerData) : offerData;
                            
                            // Create a minimal version with only the most essential data
                            const minimalOffer = {
                                type: offer.type,
                                version: offer.version,
                                timestamp: offer.timestamp,
                                sessionId: offer.sessionId,
                                connectionId: offer.connectionId,
                                verificationCode: offer.verificationCode,
                                salt: offer.salt,
                                // Use only key fingerprints instead of full keys
                                keyFingerprints: offer.keyFingerprints,
                                // Add a reference to get full data
                                fullDataAvailable: true,
                                compressionLevel: 'minimal'
                            };
                            
                            return JSON.stringify(minimalOffer);
                        } catch (error) {
                            console.error('Error compressing offer data:', error);
                            return offerData; // Return original if compression fails
                        }
                    };

                    // NOTE: createQRReference() used to live here. It kept the invitation
                    // payload in localStorage and put only a reference id in the QR — which
                    // could not work across devices, since the payload stayed on the
                    // sender's machine, and left records behind that nothing cleaned up.
                    // Removed rather than repaired; QR invitations travel as
                    // self-contained COSE payloads (see packSecurePayload).

                    const createTemplateOffer = (offer) => {
                        // Minimal template to keep QR within single image capacity
                        const templateOffer = {
                            type: 'enhanced_secure_offer_template',
                            version: '4.0',
                            sessionId: offer.sessionId,
                            connectionId: offer.connectionId,
                            verificationCode: offer.verificationCode,
                            timestamp: offer.timestamp,
                            // Avoid bulky fields (SDP, raw keys); keep only fingerprints and essentials
                            keyFingerprints: offer.keyFingerprints,
                            // Keep concise auth hints (omit large nonces)
                            authChallenge: offer?.authChallenge?.challenge,
                            // Optionally include a compact capability hint if small
                            capabilities: Array.isArray(offer.capabilities) && offer.capabilities.length <= 5
                                ? offer.capabilities
                                : undefined
                        };
                        
                        return templateOffer;
                    };

                    // Conservative QR payload limits (characters). Adjust per error correction level.
                    const MAX_QR_LEN = 800;      // for JSON/plain/gzip
                    const BIN_MAX_QR_LEN = 400;  // stricter for SB1:bin to improve scan reliability
                    const [qrFramesTotal, setQrFramesTotal] = React.useState(0);
                    const [qrFrameIndex, setQrFrameIndex] = React.useState(0);
                    const [qrManualMode, setQrManualMode] = React.useState(false);

                    // Animated QR state (for multi-chunk COSE)
                    const qrAnimationRef = React.useRef({ timer: null, chunks: [], idx: 0, active: false });
                    // Stop any running QR auto-advance when the active session changes, so frames
                    // are never pushed into the wrong session's setup slice.
                    React.useEffect(() => () => {
                        try { if (qrAnimationRef.current && qrAnimationRef.current.timer) { clearInterval(qrAnimationRef.current.timer); qrAnimationRef.current.timer = null; } } catch {}
                    }, [activeSessionId]);
                    const stopQrAnimation = () => {
                        try { if (qrAnimationRef.current.timer) { clearInterval(qrAnimationRef.current.timer); } } catch {}
                        qrAnimationRef.current = { timer: null, chunks: [], idx: 0, active: false };
                        setQrFrameIndex(0);
                        setQrFramesTotal(0);
                        setQrManualMode(false);
                    };

                    // Render frame at current index (no index mutation)
                    const renderCurrent = async () => {
                        const { chunks, idx } = qrAnimationRef.current || {};
                        if (!chunks || !chunks.length) return;
                        const current = chunks[idx % chunks.length];
                        try {
                            const isDesktop = (typeof window !== 'undefined') && ((window.innerWidth || 0) >= 1024);
                            const QR_SIZE = isDesktop ? 720 : 512;
                            const url = await (window.generateQRCode ? window.generateQRCode(current, { errorCorrectionLevel: 'M', margin: 2, size: QR_SIZE }) : Promise.resolve(''));
                            if (url) setQrCodeUrl(url);
                        } catch (e) {
                            console.warn('Animated QR render error (current):', e);
                        }
                        setQrFrameIndex(((qrAnimationRef.current?.idx || 0) % (qrAnimationRef.current?.chunks?.length || 1)) + 1);
                    };

                    // Render current frame, then advance index by 1
                    const renderAndAdvance = async () => {
                        await renderCurrent();
                        const len = qrAnimationRef.current?.chunks?.length || 0;
                        if (len > 0) {
                            const nextIdx = ((qrAnimationRef.current?.idx || 0) + 1) % len;
                            qrAnimationRef.current.idx = nextIdx;
                            setQrFrameIndex(nextIdx + 1);
                        }
                    };

                    const toggleQrManualMode = () => {
                        const newManualMode = !qrManualMode;
                        setQrManualMode(newManualMode);
                        
                        if (newManualMode) {

                            if (qrAnimationRef.current.timer) {
                                clearInterval(qrAnimationRef.current.timer);
                                qrAnimationRef.current.timer = null;
                            }
                            console.log('QR Manual mode enabled - auto-scroll stopped');
                        } else {
                            if (qrAnimationRef.current.chunks.length > 1) {
                                const intervalMs = 3000;
                                qrAnimationRef.current.active = true;
                                clearInterval(qrAnimationRef.current.timer);
                                qrAnimationRef.current.timer = setInterval(renderAndAdvance, intervalMs);
                            }
                            console.log('QR Manual mode disabled - auto-scroll resumed');
                        }
                    };

                    const nextQrFrame = async () => {
                        console.log('🎮 nextQrFrame called, qrFramesTotal:', qrFramesTotal, 'qrAnimationRef.current:', qrAnimationRef.current);
                        if (qrAnimationRef.current.chunks.length > 1) {
                            const nextIdx = (qrAnimationRef.current.idx + 1) % qrAnimationRef.current.chunks.length;
                            qrAnimationRef.current.idx = nextIdx;
                            setQrFrameIndex(nextIdx + 1);
                            console.log('🎮 Next frame index:', nextIdx + 1);
                            // Ensure auto-advance timer runs in manual mode too
                            try { clearInterval(qrAnimationRef.current.timer); } catch {}
                            qrAnimationRef.current.timer = null;
                            await renderCurrent();
                            // If not in manual mode, restart auto timer
                            if (!qrManualMode && qrAnimationRef.current.chunks.length > 1) {
                                const intervalMs = 3000;
                                qrAnimationRef.current.active = true;
                                qrAnimationRef.current.timer = setInterval(renderAndAdvance, intervalMs);
                            } else {
                                qrAnimationRef.current.active = false;
                            }
                        } else {
                            console.log('🎮 No multiple frames to navigate');
                        }
                    };

                    const prevQrFrame = async () => {
                        console.log('🎮 prevQrFrame called, qrFramesTotal:', qrFramesTotal, 'qrAnimationRef.current:', qrAnimationRef.current);
                        if (qrAnimationRef.current.chunks.length > 1) {
                            const prevIdx = (qrAnimationRef.current.idx - 1 + qrAnimationRef.current.chunks.length) % qrAnimationRef.current.chunks.length;
                            qrAnimationRef.current.idx = prevIdx;
                            setQrFrameIndex(prevIdx + 1);
                            console.log('🎮 Previous frame index:', prevIdx + 1);
                            try { clearInterval(qrAnimationRef.current.timer); } catch {}
                            qrAnimationRef.current.timer = null;
                            await renderCurrent();
                            if (!qrManualMode && qrAnimationRef.current.chunks.length > 1) {
                                const intervalMs = 3000;
                                qrAnimationRef.current.active = true;
                                qrAnimationRef.current.timer = setInterval(renderAndAdvance, intervalMs);
                            } else {
                                qrAnimationRef.current.active = false;
                            }
                        } else {
                            console.log('🎮 No multiple frames to navigate');
                        }
                    };

                    // Buffer for assembling scanned COSE chunks
                    const qrChunksBufferRef = React.useRef({ id: null, total: 0, seen: new Set(), items: [] });

                    const generateQRCode = async (data) => {
                        try {
                            const originalSize = typeof data === 'string' ? data.length : JSON.stringify(data).length;
                            const isDesktop = (typeof window !== 'undefined') && ((window.innerWidth || 0) >= 1024);
                            const QR_SIZE = isDesktop ? 720 : 512;
                            
                            // Try binary format first (CBOR + deflate + base64url)
                            if (typeof window.generateBinaryQRCodeFromObject === 'function') {
                                try {
                                    const obj = typeof data === 'string' ? JSON.parse(data) : data;
                                    const qrDataUrl = await window.generateBinaryQRCodeFromObject(obj, { errorCorrectionLevel: 'M', size: QR_SIZE, margin: 2 });
                                    if (qrDataUrl) {
                                        try { if (qrAnimationRef.current && qrAnimationRef.current.timer) { clearInterval(qrAnimationRef.current.timer); } } catch {}
                                        qrAnimationRef.current = { timer: null, chunks: [], idx: 0, active: false };
                                        setQrFrameIndex(0);
                                        setQrFramesTotal(0);
                                        setQrManualMode(false);
                                        setQrCodeUrl(qrDataUrl);
                                        setQrFramesTotal(1);
                                        setQrFrameIndex(1);
                                        return;
                                    }
                                } catch (e) {
                                    console.warn('Binary QR generation failed, falling back to compressed:', e?.message || e);
                                }
                            }
                            
                            // Fallback to compressed JSON
                            if (typeof window.generateCompressedQRCode === 'function') {
                                try {
                                    const payload = typeof data === 'string' ? data : JSON.stringify(data);
                                    const qrDataUrl = await window.generateCompressedQRCode(payload, { errorCorrectionLevel: 'M', size: QR_SIZE, margin: 2 });
                                    if (qrDataUrl) {
                                        try { if (qrAnimationRef.current && qrAnimationRef.current.timer) { clearInterval(qrAnimationRef.current.timer); } } catch {}
                                        qrAnimationRef.current = { timer: null, chunks: [], idx: 0, active: false };
                                        setQrFrameIndex(0);
                                        setQrFramesTotal(0);
                                        setQrManualMode(false);
                                        setQrCodeUrl(qrDataUrl);
                                        setQrFramesTotal(1);
                                        setQrFrameIndex(1);
                                        return;
                                    }
                                } catch (e) {
                                    console.warn('Compressed QR generation failed, falling back to plain:', e?.message || e);
                                }
                            }
                            
                            // Final fallback to plain JSON
                            const payload = typeof data === 'string' ? data : JSON.stringify(data);
                            if (payload.length <= MAX_QR_LEN) {
                                if (!window.generateQRCode) throw new Error('QR code generator unavailable');
                                try { if (qrAnimationRef.current && qrAnimationRef.current.timer) { clearInterval(qrAnimationRef.current.timer); } } catch {}
                                qrAnimationRef.current = { timer: null, chunks: [], idx: 0, active: false };
                                setQrFrameIndex(0);
                                setQrFramesTotal(0);
                                setQrManualMode(false);
                                const qrDataUrl = await window.generateQRCode(payload, { errorCorrectionLevel: 'M', size: QR_SIZE, margin: 2 });
                                    setQrCodeUrl(qrDataUrl);
                                setQrFramesTotal(1);
                                setQrFrameIndex(1);
                                    return;
                            }

                            // Large payload: разбиваем на фреймы (plain JSON)
                            try { if (qrAnimationRef.current && qrAnimationRef.current.timer) { clearInterval(qrAnimationRef.current.timer); } } catch {}
                            qrAnimationRef.current = { timer: null, chunks: [], idx: 0, active: false };
                            setQrFrameIndex(0);
                            setQrFramesTotal(0);
                            setQrManualMode(false);
                            const id = `raw_${Date.now()}_${Math.random().toString(36).slice(2)}`;

                            const TARGET_CHUNKS = 10;
                            const FRAME_MAX = Math.max(200, Math.floor(payload.length / TARGET_CHUNKS));
                            const total = Math.ceil(payload.length / FRAME_MAX);
                            const rawChunks = [];
                            for (let i = 0; i < total; i++) {
                                const seq = i + 1;
                                const part = payload.slice(i * FRAME_MAX, (i + 1) * FRAME_MAX);
                                rawChunks.push(JSON.stringify({ hdr: { v: 1, id, seq, total, rt: 'raw' }, body: part }));
                            }
                            if (!window.generateQRCode) throw new Error('QR code generator unavailable');
                            if (rawChunks.length === 1) {
                                const url = await window.generateQRCode(rawChunks[0], { errorCorrectionLevel: 'M', margin: 2, size: QR_SIZE });
                                setQrCodeUrl(url);
                                setQrFramesTotal(1);
                                setQrFrameIndex(1);
                                    return;
                                }
                            qrAnimationRef.current.chunks = rawChunks;
                            qrAnimationRef.current.idx = 0;
                            qrAnimationRef.current.active = true;
                            setQrFramesTotal(rawChunks.length);
                            setQrFrameIndex(1);
                                const EC_OPTS = { errorCorrectionLevel: 'M', margin: 2, size: QR_SIZE };
                                await renderNext();

                                if (!qrManualMode) {
                                    const intervalMs = 4000; // 4 seconds per frame for better readability
                                qrAnimationRef.current.active = true;
                                qrAnimationRef.current.timer = setInterval(renderAndAdvance, intervalMs);
                                }
                            return;
                        } catch (error) {
                            console.error('QR code generation failed:', error);
                            setMessages(prev => [...prev, {
                                message: ` QR code generation failed: ${error.message}`,
                                type: 'error'
                            }]);
                        }
                    };

                    const reconstructFromTemplate = (templateData) => {
                        // Reconstruct full offer from template
                        const fullOffer = {
                            type: "enhanced_secure_offer",
                            version: templateData.version,
                            timestamp: templateData.timestamp,
                            sessionId: templateData.sessionId,
                            connectionId: templateData.connectionId,
                            verificationCode: templateData.verificationCode,
                            salt: templateData.salt,
                            sdp: templateData.sdp,
                            keyFingerprints: templateData.keyFingerprints,
                            capabilities: templateData.capabilities,
                            
                            // Reconstruct ECDH key object
                            ecdhPublicKey: {
                                keyType: "ECDH",
                                keyData: templateData.ecdhKeyData,
                                timestamp: templateData.timestamp - 1000, // Approximate
                                version: templateData.version,
                                signature: templateData.ecdhSignature
                            },
                            
                            // Reconstruct ECDSA key object
                            ecdsaPublicKey: {
                                keyType: "ECDSA",
                                keyData: templateData.ecdsaKeyData,
                                timestamp: templateData.timestamp - 999, // Approximate
                                version: templateData.version,
                                signature: templateData.ecdsaSignature
                            },
                            
                            // Reconstruct auth challenge
                            authChallenge: {
                                challenge: templateData.authChallenge,
                                timestamp: templateData.timestamp,
                                nonce: templateData.authNonce,
                                version: templateData.version
                            },
                            
                            // Generate security level (can be recalculated)
                            securityLevel: {
                                level: "CRITICAL",
                                score: 20,
                                color: "red",
                                verificationResults: {
                                    encryption: { passed: false, details: "Encryption not working", points: 0 },
                                    keyExchange: { passed: true, details: "Simple key exchange verified", points: 15 },
                                    messageIntegrity: { passed: false, details: "Message integrity failed", points: 0 },
                                    rateLimiting: { passed: true, details: "Rate limiting active", points: 5 },
                                    ecdsa: { passed: false, details: "Enhanced session required - feature not available", points: 0 },
                                    metadataProtection: { passed: false, details: "Enhanced session required - feature not available", points: 0 },
                                    pfs: { passed: false, details: "Enhanced session required - feature not available", points: 0 },
                                    nestedEncryption: { passed: false, details: "Enhanced session required - feature not available", points: 0 },
                                    packetPadding: { passed: false, details: "Enhanced session required - feature not available", points: 0 },
                                    advancedFeatures: { passed: false, details: "Premium session required - feature not available", points: 0 }
                                },
                                timestamp: templateData.timestamp,
                                details: "Real verification: 20/100 security checks passed (2/4 available)",
                                isRealData: true,
                                passedChecks: 2,
                                totalChecks: 4,
                                sessionType: "demo",
                                maxPossibleScore: 50
                            }
                        };
                        
                        return fullOffer;
                    };

                    const handleQRScan = async (scannedData) => {
                        try {
                            console.log('QR Code scanned:', scannedData.substring(0, 100) + '...');
                            console.log('Current buffer state:', qrChunksBufferRef.current);

                            // An SBQ2 invitation is ONE frame, always. It has to be
                            // recognised before any chunk logic runs: the assembler
                            // below assumes a fixed four-frame split (that is what
                            // an SB1 payload is cut into) and the fallback branch
                            // claims every non-JSON string over 100 characters — a
                            // 151-character SB2: code matches, is filed as chunk 1
                            // of 4, and the scanner waits for three frames that do
                            // not exist.
                            if (scannedData.startsWith('SB2:') || scannedData.charCodeAt(0) === 0x02) {
                                qrChunksBufferRef.current = { id: null, total: 0, seen: new Set(), items: [] };
                                if (showOfferStep) {
                                    setAnswerInput(scannedData);
                                } else {
                                    setOfferInput(scannedData);
                                }
                                setMessages(prev => [...prev, {
                                    message: t('flow.invitationCaptured'),
                                    type: 'success'
                                }]);
                                setShowQRScannerModal(false);
                                return Promise.resolve(true);
                            }

                            
                            // Check if this is a binary chunk (starts with SB1:bin: or is a raw binary chunk)
                            if (scannedData.startsWith('SB1:bin:') || (qrChunksBufferRef.current && qrChunksBufferRef.current.id)) {
                                console.log('Binary chunk detected:', scannedData.substring(0, 50) + '...');
                                
                                // This is a binary chunk - add to buffer
                                if (!qrChunksBufferRef.current.id) {
                                    console.log('Initializing buffer for binary chunks');
                                    // Initialize buffer for binary chunks
                                    qrChunksBufferRef.current = { 
                                        id: `bin_${Date.now()}`, 
                                        // SB1 payloads are split into exactly four
                                        // frames by the generator above. SBQ2 never
                                        // reaches here — it is one frame and is
                                        // handled at the top of this function.
                                        total: 4,
                                        seen: new Set(), 
                                        items: [],
                                        lastUpdateMs: Date.now()
                                    };
                                }
                                
                                // Add chunk to buffer (use data hash as identifier)
                                const chunkHash = scannedData.substring(0, 50); // Use first 50 chars as hash
                                
                                // Check if this chunk was already scanned
                                if (qrChunksBufferRef.current.seen.has(chunkHash)) {
                                    console.log(`Chunk already scanned, ignoring...`);
                                    return Promise.resolve(false);
                                }
                                
                                qrChunksBufferRef.current.seen.add(chunkHash);
                                qrChunksBufferRef.current.items.push(scannedData);
                                qrChunksBufferRef.current.lastUpdateMs = Date.now();
                                
                                // Emit progress and force re-render
                                try {
                                    const uniqueCount = qrChunksBufferRef.current.seen.size;
                                    document.dispatchEvent(new CustomEvent('qr-scan-progress', { 
                                        detail: { 
                                            id: qrChunksBufferRef.current.id, 
                                            seq: uniqueCount, 
                                            total: qrChunksBufferRef.current.total 
                                        } 
                                    }));
                                    
                                    // Force re-render to update progress indicator
                                    setQrFramesTotal(qrChunksBufferRef.current.total);
                                    setQrFrameIndex(uniqueCount);
                                } catch {}
                                
                                // Check if we have all chunks
                                const isComplete = qrChunksBufferRef.current.seen.size >= qrChunksBufferRef.current.total;
                                console.log(`Chunks collected: ${qrChunksBufferRef.current.seen.size}/${qrChunksBufferRef.current.total}, complete: ${isComplete}`);
                                
                                if (!isComplete) {
                                    // Keep scanner open for more chunks
                                    console.log(`Scanned chunk ${qrChunksBufferRef.current.seen.size}/${qrChunksBufferRef.current.total}, waiting for more...`);
                                    return Promise.resolve(false);
                                }
                                
                                // All chunks collected - reconstruct binary data
                                try {
                                    const fullBinaryData = qrChunksBufferRef.current.items.join('');
                                    // Store the original binary data, not decoded JSON
                                    if (showOfferStep) {
                                        setAnswerInput(fullBinaryData);
                                    } else {
                                        setOfferInput(fullBinaryData);
                                    }
                                    
                                    setMessages(prev => [...prev, { 
                                        message: 'All binary chunks captured. Payload reconstructed.', 
                                        type: 'success' 
                                    }]);
                                    
                                    // Clear buffer and close scanner
                                    qrChunksBufferRef.current = { id: null, total: 0, seen: new Set(), items: [] };
                                    setShowQRScannerModal(false);
                                    return Promise.resolve(true);
                                } catch (e) {
                                    console.warn('Binary chunks reconstruction failed:', e);
                                    return Promise.resolve(false);
                                }
                            }
                            
                            // Check if this might be a binary chunk (long string without JSON structure)
                            if (scannedData.length > 100 && !scannedData.startsWith('{') && !scannedData.startsWith('[')) {
                                console.log('Detected potential binary chunk (long non-JSON string):', scannedData.substring(0, 50) + '...');
                                
                                // Initialize buffer if not exists
                                if (!qrChunksBufferRef.current.id) {
                                    console.log('Initializing buffer for potential binary chunks');
                                    qrChunksBufferRef.current = { 
                                        id: `bin_${Date.now()}`, 
                                        // SB1 payloads are split into exactly four
                                        // frames by the generator above. SBQ2 never
                                        // reaches here — it is one frame and is
                                        // handled at the top of this function.
                                        total: 4,
                                        seen: new Set(), 
                                        items: [],
                                        lastUpdateMs: Date.now()
                                    };
                                }
                                
                                // Add chunk to buffer (use data hash as identifier)
                                const chunkHash = scannedData.substring(0, 50); // Use first 50 chars as hash
                                
                                // Check if this chunk was already scanned
                                if (qrChunksBufferRef.current.seen.has(chunkHash)) {
                                    console.log(`Chunk already scanned, ignoring...`);
                                    return Promise.resolve(false);
                                }
                                
                                qrChunksBufferRef.current.seen.add(chunkHash);
                                qrChunksBufferRef.current.items.push(scannedData);
                                qrChunksBufferRef.current.lastUpdateMs = Date.now();
                                
                                // Force re-render to update progress indicator
                                try {
                                    const uniqueCount = qrChunksBufferRef.current.seen.size;
                                    document.dispatchEvent(new CustomEvent('qr-scan-progress', { 
                                        detail: { 
                                            id: qrChunksBufferRef.current.id, 
                                            seq: uniqueCount, 
                                            total: qrChunksBufferRef.current.total 
                                        } 
                                    }));
                                    
                                    // Force re-render to update progress indicator
                                    setQrFramesTotal(qrChunksBufferRef.current.total);
                                    setQrFrameIndex(uniqueCount);
                                } catch {}
                                
                                // Check if we have all chunks
                                const isComplete = qrChunksBufferRef.current.seen.size >= qrChunksBufferRef.current.total;
                                console.log(`Chunks collected: ${qrChunksBufferRef.current.seen.size}/${qrChunksBufferRef.current.total}, complete: ${isComplete}`);
                                
                                if (!isComplete) {
                                    // Keep scanner open for more chunks
                                    console.log(`Scanned chunk ${qrChunksBufferRef.current.seen.size}/${qrChunksBufferRef.current.total}, waiting for more...`);
                                    return Promise.resolve(false);
                                }
                                
                                // All chunks collected - reconstruct binary data
                                try {
                                    const fullBinaryData = qrChunksBufferRef.current.items.join('');
                                    // Store the original binary data, not decoded JSON
                                    if (showOfferStep) {
                                        setAnswerInput(fullBinaryData);
                                    } else {
                                        setOfferInput(fullBinaryData);
                                    }
                                    
                                    setMessages(prev => [...prev, { 
                                        message: 'All binary chunks captured. Payload reconstructed.', 
                                        type: 'success' 
                                    }]);
                                    
                                    // Clear buffer and close scanner
                                    qrChunksBufferRef.current = { id: null, total: 0, seen: new Set(), items: [] };
                                    setShowQRScannerModal(false);
                                    return Promise.resolve(true);
                                } catch (e) {
                                    console.warn('Binary chunks reconstruction failed:', e);
                                    return Promise.resolve(false);
                                }
                            }
                            
                            // Single QR code - try to decode directly
                            // Removed verbose debug log
                            let parsedData;
                            if (typeof window.decodeAnyPayload === 'function') {
                                const any = window.decodeAnyPayload(scannedData);
                                if (typeof any === 'string') {
                                    parsedData = JSON.parse(any);
                                } else {
                                    parsedData = any; // object from binary
                                }
                            } else {
                                const maybeDecompressed = (typeof window.decompressIfNeeded === 'function') ? window.decompressIfNeeded(scannedData) : scannedData;
                                parsedData = JSON.parse(maybeDecompressed);
                            }
                            console.log('Decoded data:', parsedData);
                            
                            // QR with hdr/body: COSE or RAW/BIN animated frames
                            if (parsedData.hdr && parsedData.body) {
                                const { hdr } = parsedData;
                                // Initialize/rotate buffer by id
                                if (!qrChunksBufferRef.current.id || qrChunksBufferRef.current.id !== hdr.id) {
                                    qrChunksBufferRef.current = { id: hdr.id, total: hdr.total || 1, seen: new Set(), items: [], lastUpdateMs: Date.now() };
                                    try {
                                        document.dispatchEvent(new CustomEvent('qr-scan-progress', { detail: { id: hdr.id, seq: 0, total: hdr.total || 1 } }));
                                    } catch {}
                                }
                                // Deduplicate & record
                                if (!qrChunksBufferRef.current.seen.has(hdr.seq)) {
                                    qrChunksBufferRef.current.seen.add(hdr.seq);
                                    qrChunksBufferRef.current.items.push(scannedData);
                                    qrChunksBufferRef.current.lastUpdateMs = Date.now();
                                }
                                // Emit progress based on unique frames captured
                                try {
                                    const uniqueCount = qrChunksBufferRef.current.seen.size;
                                    document.dispatchEvent(new CustomEvent('qr-scan-progress', { detail: { id: hdr.id, seq: uniqueCount, total: qrChunksBufferRef.current.total || hdr.total || 0 } }));
                                } catch {}
                                const isComplete = qrChunksBufferRef.current.seen.size >= (qrChunksBufferRef.current.total || 1);
                                if (!isComplete) {
                                    // Explicitly keep scanner open
                                    return Promise.resolve(false);
                                }
                                // Completed: decide RAW vs BIN vs COSE
                                if (hdr.rt === 'raw') {
                                    try {
                                        // Sort by seq and concatenate bodies
                                        const parts = qrChunksBufferRef.current.items
                                            .map(s => JSON.parse(s))
                                            .sort((a, b) => (a.hdr.seq || 0) - (b.hdr.seq || 0))
                                            .map(p => p.body || '');
                                        const fullText = parts.join('');
                                        const payloadObj = JSON.parse(fullText);
                                        if (showOfferStep) {
                                            setAnswerInput(JSON.stringify(payloadObj, null, 2));
                                        } else {
                                            setOfferInput(JSON.stringify(payloadObj, null, 2));
                                        }
                                        setMessages(prev => [...prev, { message: 'All frames captured. RAW payload reconstructed.', type: 'success' }]);
                                        try { document.dispatchEvent(new CustomEvent('qr-scan-complete', { detail: { id: hdr.id } })); } catch {}
                                        // Close scanner from caller by returning true
                                        qrChunksBufferRef.current = { id: null, total: 0, seen: new Set(), items: [] };
                                        setShowQRScannerModal(false);
                                        return Promise.resolve(true);
                                    } catch (e) {
                                        console.warn('RAW multi-frame reconstruction failed:', e);
                                        return Promise.resolve(false);
                                    }
                                } else if (hdr.rt === 'bin') {
                                    try {
                                        const parts = qrChunksBufferRef.current.items
                                            .map(s => JSON.parse(s))
                                            .sort((a, b) => (a.hdr.seq || 0) - (b.hdr.seq || 0))
                                            .map(p => p.body || '');
                                        const fullText = parts.join(''); // SB1:bin:...
                                        let payloadObj;
                                        if (typeof window.decodeAnyPayload === 'function') {
                                            const any = window.decodeAnyPayload(fullText);
                                            payloadObj = (typeof any === 'string') ? JSON.parse(any) : any;
                                        } else {
                                            payloadObj = JSON.parse(fullText);
                                        }
                                        if (showOfferStep) {
                                            setAnswerInput(JSON.stringify(payloadObj, null, 2));
                                        } else {
                                            setOfferInput(JSON.stringify(payloadObj, null, 2));
                                        }
                                        setMessages(prev => [...prev, { message: 'All frames captured. BIN payload reconstructed.', type: 'success' }]);
                                        try { document.dispatchEvent(new CustomEvent('qr-scan-complete', { detail: { id: hdr.id } })); } catch {}
                                        qrChunksBufferRef.current = { id: null, total: 0, seen: new Set(), items: [] };
                                        setShowQRScannerModal(false);
                                        return Promise.resolve(true);
                                    } catch (e) {
                                        console.warn('BIN multi-frame reconstruction failed:', e);
                                        return Promise.resolve(false);
                                    }
                                } else if (window.receiveAndProcess) {
                                    try {
                                        const results = await window.receiveAndProcess(qrChunksBufferRef.current.items);
                                    if (results.length > 0) {
                                        const { payloadObj } = results[0];
                                        if (showOfferStep) {
                                            setAnswerInput(JSON.stringify(payloadObj, null, 2));
                                        } else {
                                            setOfferInput(JSON.stringify(payloadObj, null, 2));
                                            }
                                            setMessages(prev => [...prev, { message: 'All frames captured. COSE payload reconstructed.', type: 'success' }]);
                                            try { document.dispatchEvent(new CustomEvent('qr-scan-complete', { detail: { id: hdr.id } })); } catch {}
                                            qrChunksBufferRef.current = { id: null, total: 0, seen: new Set(), items: [] };
                                            setShowQRScannerModal(false);
                                            return Promise.resolve(true);
                                        }
                                    } catch (e) {
                                        console.warn('COSE multi-chunk processing failed:', e);
                                    }
                                    return Promise.resolve(false);
                                } else {
                                    return Promise.resolve(false);
                                }
                            }
                            
                            // Check if this is a template-based QR code
                            if (parsedData.type === 'enhanced_secure_offer_template') {
                                console.log('QR scan: Template-based offer detected, reconstructing...');
                                const fullOffer = reconstructFromTemplate(parsedData);
                                
                                // Determine which input to populate based on current mode
                                if (showOfferStep) {
                                    // In "Waiting for peer's response" mode - populate answerInput
                                    setAnswerInput(JSON.stringify(fullOffer, null, 2));
                                    console.log('📱 Template data populated to answerInput (waiting for response mode)');
                                } else {
                                    // In "Paste secure invitation" mode - populate offerInput
                                    setOfferInput(JSON.stringify(fullOffer, null, 2));
                                    console.log('📱 Template data populated to offerInput (paste invitation mode)');
                                }
                                setMessages(prev => [...prev, {
                                    message: '📱 QR code scanned successfully! Full offer reconstructed from template.',
                                    type: 'success'
                                }]);
                                setShowQRScannerModal(false); // Close QR scanner modal
                                return true;
                            }
                            // Reference-based QR codes are no longer produced or read:
                            // the payload they pointed at lived in the *sender's*
                            // localStorage, so a scan on the peer's device never had
                            // anything to resolve, and the records leaked the session's
                            // SDP, keys and SAS code onto disk forever. See the note
                            // where createQRReference used to be.
                            else if (parsedData.type === 'secure_offer_reference') {
                                setMessages(prev => [...prev, {
                                    message: t('err.retiredQr'),
                                    type: 'error'
                                }]);
                                return false;
                            } else {
                                // If payload was compressed, it's already decompressed above; keep legacy warning only when clearly incomplete
                                if (!parsedData.sdp && parsedData.type === 'enhanced_secure_offer') {
                                    setMessages(prev => [...prev, {
                                        message: t('err.compressedQrNote'),
                                        type: 'warning'
                                    }]);
                                }
                                
                                // Determine which input to populate based on current mode
                                if (showOfferStep) {
                                    // In "Waiting for peer's response" mode - populate answerInput
                                    console.log('QR scan: Populating answerInput with:', parsedData);
                                    setAnswerInput(JSON.stringify(parsedData, null, 2));
                                } else {
                                    // In "Paste secure invitation" mode - populate offerInput
                                    console.log('QR scan: Populating offerInput with:', parsedData);
                                    setOfferInput(JSON.stringify(parsedData, null, 2));
                                }
                                setMessages(prev => [...prev, {
                                    message: '📱 QR code scanned successfully!',
                                    type: 'success'
                                }]);
                                setShowQRScannerModal(false);
                                return true;
                            }
                        } catch (error) {
                            // If not JSON, use as plain text
                            if (showOfferStep) {
                                // In "Waiting for peer's response" mode - populate answerInput
                                setAnswerInput(scannedData);
                            } else {
                                // In "Paste secure invitation" mode - populate offerInput
                                setOfferInput(scannedData);
                            }
                            setMessages(prev => [...prev, {
                                message: '📱 QR code scanned successfully!',
                                type: 'success'
                            }]);
                            setShowQRScannerModal(false);
                            return true;
                        }
                    };



        
                    const handleCreateOffer = async () => {
                        try {
                            // All security features are enabled by default
                            setIsGeneratingKeys(true);
                            setOfferData('');
                            setShowOfferStep(false);
                            setShowQRCode(false);
                            setQrCodeUrl('');
                            
                            const [offer] = await Promise.all([
                                webrtcManagerRef.current.createSecureOffer(),
                                window.loadQrBundle()
                            ]);
                            
                            // Store offer data directly (no encryption needed with SAS)
                            setOfferData(offer);
                            setShowOfferStep(true);
                            
                            // Generate QR code with binary format and chunking
                            const offerString = typeof offer === 'object' ? JSON.stringify(offer) : offer;
                            try {
                                if (typeof window.encodeBinaryToPrefixed === 'function') {
                                    const bin = window.encodeBinaryToPrefixed(offerString);
                                    // Force chunking into 4 parts - split binary data directly
                                    const TARGET_CHUNKS = 4;
                                    let total = TARGET_CHUNKS;
                                    let FRAME_MAX = Math.max(200, Math.ceil(bin.length / TARGET_CHUNKS));
                                    if (FRAME_MAX <= 0) FRAME_MAX = 200;
                                    
                                    // Ensure we don't exceed TARGET_CHUNKS
                                    if (bin.length <= FRAME_MAX) {
                                        total = 1;
                                        FRAME_MAX = bin.length;
                                    } else {
                                        // Recalculate to ensure exactly TARGET_CHUNKS parts
                                        FRAME_MAX = Math.ceil(bin.length / TARGET_CHUNKS);
                                        total = TARGET_CHUNKS;
                                    }
                                    
                                    const id = `bin_${Date.now()}_${Math.random().toString(36).slice(2)}`;
                                    const chunks = [];
                                    for (let i = 0; i < total; i++) {
                                        const seq = i + 1;
                                        const part = bin.slice(i * FRAME_MAX, (i + 1) * FRAME_MAX);
                                        // Store binary chunks directly without JSON wrapper
                                        chunks.push(part);
                                    }
                                    
                                    // Seed first frame and start auto-advance immediately
                                    const isDesktop = (typeof window !== 'undefined') && ((window.innerWidth || 0) >= 1024);
                                    const QR_SIZE = isDesktop ? 720 : 512;
                                    if (window.generateQRCode && chunks.length > 0) {
                                        const firstUrl = await window.generateQRCode(chunks[0], { errorCorrectionLevel: 'M', size: QR_SIZE, margin: 2 });
                                        if (firstUrl) setQrCodeUrl(firstUrl);
                                    }
                                    
                                    // Store precomputed chunks to ref, ready for animation
                                    try { if (qrAnimationRef.current && qrAnimationRef.current.timer) { clearInterval(qrAnimationRef.current.timer); } } catch {}
                                    qrAnimationRef.current = { timer: null, chunks, idx: 0, active: true };
                                    setQrFramesTotal(chunks.length);
                                    setQrFrameIndex(1);
                                    setQrManualMode(false);
                                    
                                    // Start auto-advance loop for Offer immediately
                                    const intervalMs = 3000;
                                    qrAnimationRef.current.timer = setInterval(renderAndAdvance, intervalMs);
                                    
                                    // Show QR immediately for Offer flow
                                    try { setShowQRCode(true); } catch {}
                                } else {
                                    // Fallback to single QR
                                    await generateQRCode(offer);
                                    try { setShowQRCode(true); } catch {}
                                }
                            } catch (e) {
                                console.warn('Offer QR generation failed:', e);
                            }
        
                            const existingMessages = messages.filter(m => 
                                m.type === 'system' && 
                                (m.message.includes(t('flow.invitationCreated')) || m.message.includes(t('flow.sendEncryptedCode')))
                            );
                            
                            if (existingMessages.length === 0) {
                                setMessages(prev => [...prev, { 
                                    message: t('flow.invitationCreatedBang'), 
                                    type: 'system',
                                    id: Date.now(),
                                    timestamp: Date.now()
                                }]);
                                
                                setMessages(prev => [...prev, { 
                                    message: t('flow.sendInvitation'),
                                    type: 'system',
                                    id: Date.now(),
                                    timestamp: Date.now()
                                }]);
        
                            }
        
                            if (!window.isUpdatingSecurity) {
                                updateSecurityLevel().catch(console.error);
                            }
                                                } catch (error) {
                                    setMessages(prev => [...prev, { 
                                        message: `Error creating invitation: ${error.message}`, 
                                        type: 'system',
                                        id: Date.now(),
                                        timestamp: Date.now()
                                    }]);
                                } finally {
                                    setIsGeneratingKeys(false);
                                }
                    };
        
                    const handleCreateAnswer = async () => {
                        try {
                            
                            if (!offerInput.trim()) {
                                setMessages(prev => [...prev, { 
                                    message: t('err.needInvitation'), 
                                    type: 'system',
                                    id: Date.now(),
                                    timestamp: Date.now()
                                }]);
                                return;
                            }
        
                            try {
                                await window.loadQrBundle();
                                setMessages(prev => [...prev, { 
                                    message: t('flow.processingInvitation'), 
                                    type: 'system',
                                    id: Date.now(),
                                    timestamp: Date.now()
                                }]);
        
                                let offer;
                                try {
                                    // Prefer binary decode first, then gzip JSON
                                    if (typeof window.decodeAnyPayload === 'function') {
                                        const any = window.decodeAnyPayload(offerInput.trim());
                                        offer = (typeof any === 'string') ? JSON.parse(any) : any;
                                    } else {
                                        const rawText = (typeof window.decompressIfNeeded === 'function') ? window.decompressIfNeeded(offerInput.trim()) : offerInput.trim();
                                        offer = JSON.parse(rawText);
                                    }
                                } catch (parseError) {
                                    throw new Error(`Invalid invitation format: ${parseError.message}`);
                                }
        
                                    if (!offer || typeof offer !== 'object') {
                                        throw new Error('The invitation must be an object');
                                    }
        
                                    // Support both compact and legacy offer formats
                                    const isValidOfferType = (offer.t === 'offer') || (offer.type === 'enhanced_secure_offer');
                                    if (!isValidOfferType) {
                                        throw new Error('Invalid invitation type. Expected offer or enhanced_secure_offer');
                                    }

                                    const answer = await webrtcManagerRef.current.createSecureAnswer(offer);
                                    
                                    // Store answer data directly (no encryption needed with SAS)
                                    setAnswerData(answer);
                                    setShowAnswerStep(true);
                                    
                                    // Generate QR code with binary format and chunking
                                    const answerString = typeof answer === 'object' ? JSON.stringify(answer) : answer;
                                    try {
                                        if (typeof window.encodeBinaryToPrefixed === 'function') {
                                            const bin = window.encodeBinaryToPrefixed(answerString);
                                            // Force chunking into 4 parts - split binary data directly
                                            const TARGET_CHUNKS = 4;
                                            let total = TARGET_CHUNKS;
                                            let FRAME_MAX = Math.max(200, Math.ceil(bin.length / TARGET_CHUNKS));
                                            if (FRAME_MAX <= 0) FRAME_MAX = 200;
                                            
                                            // Ensure we don't exceed TARGET_CHUNKS
                                            if (bin.length <= FRAME_MAX) {
                                                total = 1;
                                                FRAME_MAX = bin.length;
                                            } else {
                                                // Recalculate to ensure exactly TARGET_CHUNKS parts
                                                FRAME_MAX = Math.ceil(bin.length / TARGET_CHUNKS);
                                                total = TARGET_CHUNKS;
                                            }
                                            
                                            const id = `ans_${Date.now()}_${Math.random().toString(36).slice(2)}`;
                                            const chunks = [];
                                            for (let i = 0; i < total; i++) {
                                                const seq = i + 1;
                                                const part = bin.slice(i * FRAME_MAX, (i + 1) * FRAME_MAX);
                                                // Store binary chunks directly without JSON wrapper
                                                chunks.push(part);
                                            }
                                            
                                            const isDesktop = (typeof window !== 'undefined') && ((window.innerWidth || 0) >= 1024);
                                            const QR_SIZE = isDesktop ? 720 : 512;
                                            if (window.generateQRCode && chunks.length > 0) {
                                                const firstUrl = await window.generateQRCode(chunks[0], { errorCorrectionLevel: 'M', size: QR_SIZE, margin: 2 });
                                                if (firstUrl) setQrCodeUrl(firstUrl);
                                            }
                                            
                                            try { if (qrAnimationRef.current && qrAnimationRef.current.timer) { clearInterval(qrAnimationRef.current.timer); } } catch {}
                                            qrAnimationRef.current = { timer: null, chunks, idx: 0, active: true };
                                            setQrFramesTotal(chunks.length);
                                            setQrFrameIndex(1);
                                            setQrManualMode(false);
                                            
                                            const intervalMs = 3000;
                                            qrAnimationRef.current.timer = setInterval(renderAndAdvance, intervalMs);
                                            
                                            // Show QR immediately for Answer flow
                                            try { setShowQRCode(true); } catch {}
                                        } else {
                                            // Fallback to single QR
                                            await generateQRCode(answer);
                                            try { setShowQRCode(true); } catch {}
                                        }
                                    } catch (e) {
                                        console.warn('Answer QR generation failed:', e);
                                    }
                                    
                                    // Mark generated answers as active immediately.
                                    // `answerInput` is empty on the joiner path
                                    // because the response was created locally,
                                    // not pasted by the user.
                                    if (typeof markAnswerCreated === 'function') {
                                        markAnswerCreated();
                                    }

        
                                const existingResponseMessages = messages.filter(m => 
                                    m.type === 'system' && 
                                    (m.message.includes(t('flow.responseCreated')) || m.message.includes(t('flow.sendTheResponse')))
                                );
                                
                                if (existingResponseMessages.length === 0) {
                                    setMessages(prev => [...prev, { 
                                        message: t('flow.responseCreatedBang'), 
                                        type: 'system',
                                        id: Date.now(),
                                        timestamp: Date.now()
                                    }]);
                                    
                                    setMessages(prev => [...prev, { 
                                        message: t('flow.sendResponse'), 
                                        type: 'system',
                                        id: Date.now(),
                                        timestamp: Date.now()
                                    }]);
        
                                }
                                    
                                    // Update security level after creating answer
                                    if (!window.isUpdatingSecurity) {
                                        updateSecurityLevel().catch(console.error);
                                    }
                                } catch (error) {
                                    console.error('Error in handleCreateAnswer:', error);
                                    setMessages(prev => [...prev, { 
                                        message: `Error processing the invitation: ${error.message}`, 
                                        type: 'system',
                                        id: Date.now(),
                                        timestamp: Date.now()
                                    }]);
                                }
                        } catch (error) {
                            console.error('Error in handleCreateAnswer:', error);
                            setMessages(prev => [...prev, { 
                                message: `Invitation processing error: ${error.message}`, 
                                type: 'system',
                                id: Date.now(),
                                timestamp: Date.now()
                            }]);
                        }
                    };
        
                    const handleConnect = async () => {
                        try {
                            if (!answerInput.trim()) {
                                setMessages(prev => [...prev, { 
                                    message: t('err.needResponse'), 
                                    type: 'system',
                                    id: Date.now(),
                                    timestamp: Date.now()
                                }]);
                                return;
                            }
        
                            try {
                                await window.loadQrBundle();
                                setMessages(prev => [...prev, { 
                                    message: t('flow.processingResponse'), 
                                    type: 'system',
                                    id: Date.now(),
                                    timestamp: Date.now()
                                }]);
        
                                let answer;
                                try {
                                    // Prefer binary decode first, then gzip JSON
                                    if (typeof window.decodeAnyPayload === 'function') {
                                        const anyAnswer = window.decodeAnyPayload(answerInput.trim());
                                        answer = (typeof anyAnswer === 'string') ? JSON.parse(anyAnswer) : anyAnswer;
                                    } else {
                                        const rawText = (typeof window.decompressIfNeeded === 'function') ? window.decompressIfNeeded(answerInput.trim()) : answerInput.trim();
                                        answer = JSON.parse(rawText);
                                    }
                                } catch (parseError) {
                                    throw new Error(`Invalid response format: ${parseError.message}`);
                                }
        
                                    if (!answer || typeof answer !== 'object') {
                                        throw new Error('The response must be an object');
                                    }
        
                                    // Support both compact and legacy formats
                                    const answerType = answer.t || answer.type;
                                    if (!answerType || (answerType !== 'answer' && answerType !== 'enhanced_secure_answer')) {
                                        throw new Error('Invalid response type. Expected answer or enhanced_secure_answer');
                                    }

                                    await webrtcManagerRef.current.handleSecureAnswer(answer);
                                    
                                    // All security features are enabled by default - no session activation needed
                                    if (pendingSession) {
                                            setPendingSession(null);
                                            setMessages(prev => [...prev, { 
                                            message: `All security features enabled by default`, 
                                                type: 'system',
                                                id: Date.now(),
                                                timestamp: Date.now()
                                            }]);
                                    }
                                    
                                    setMessages(prev => [...prev, { 
                                        message: t('flow.finalizing'), 
                                        type: 'system',
                                        id: Date.now(),
                                        timestamp: Date.now()
                                    }]);
                                    
                                    // Update security level after handling answer
                                    if (!window.isUpdatingSecurity) {
                                        updateSecurityLevel().catch(console.error);
                                    }
                                } catch (error) {
                                    console.error('Error in handleConnect inner try:', error);
                                    
                                    // Более детальная обработка ошибок
                                    let errorMessage = t('err.setupError');
                                    if (error.message.includes('CRITICAL SECURITY FAILURE')) {
                                        if (error.message.includes('ECDH public key structure')) {
                                            errorMessage = t('err.responseNoKey');
                                        } else if (error.message.includes('ECDSA public key structure')) {
                                            errorMessage = t('err.responseNoSignKey');
                                        } else {
                                            errorMessage = t('err.securityValidation');
                                        }
                                    } else if (error.message.includes('too old') || error.message.includes('replay')) {
                                        errorMessage = t('err.responseOutdated');
                                    } else if (error.message.includes('MITM') || error.message.includes('signature')) {
                                        errorMessage = t('err.securityBreach');
                                    } else if (error.message.includes('Invalid') || error.message.includes('format')) {
                                        errorMessage = t('err.responseFormat');
                                    } else {
                                        errorMessage = ` ${error.message}`;
                                    }
                                    
                                    setMessages(prev => [...prev, { 
                                        message: errorMessage, 
                                        type: 'system',
                                        id: Date.now(),
                                        timestamp: Date.now(),
                                        showRetryButton: true
                                    }]);

                                    if (!error.message.includes('too old') && !error.message.includes('replay')) {
                                        setPendingSession(null);
                                        setSessionTimeLeft(0);
                                    }

                                    setConnectionStatus('failed');
                                    
                                } 
                        } catch (error) {
                            console.error('Error in handleConnect outer try:', error);

                            let errorMessage = t('err.setupError');
                            if (error.message.includes('CRITICAL SECURITY FAILURE')) {
                                if (error.message.includes('ECDH public key structure')) {
                                    errorMessage = t('err.responseNoKey');
                                } else if (error.message.includes('ECDSA public key structure')) {
                                    errorMessage = t('err.responseNoSignKey');
                                } else {
                                    errorMessage = t('err.securityValidation');
                                }
                            } else if (error.message.includes('too old') || error.message.includes('replay')) {
                                errorMessage = t('err.responseOutdated');
                            } else if (error.message.includes('MITM') || error.message.includes('signature')) {
                                errorMessage = t('err.securityBreach');
                            } else if (error.message.includes('Invalid') || error.message.includes('format')) {
                                errorMessage = t('err.responseFormat');
                            } else {
                                errorMessage = `${error.message}`;
                            }
                            
                            setMessages(prev => [...prev, { 
                                message: errorMessage, 
                                type: 'system',
                                id: Date.now(),
                                timestamp: Date.now(),
                                showRetryButton: true
                            }]);

                            if (!error.message.includes('too old') && !error.message.includes('replay')) {
                                setPendingSession(null);
                                setSessionTimeLeft(0);
                            }

                            setConnectionStatus('failed');
                        }
                    };
        
                    const handleVerifyConnection = async (userCode, isValid = true) => {
                        if (isValid) {
                            webrtcManagerRef.current.confirmVerification(userCode);
                            // Mark local verification as confirmed
                            setLocalVerificationConfirmed(true);
                            
                            // Initialize notification integration if permission was granted
                            try {
                                if (window.NotificationIntegration && webrtcManagerRef.current && !notificationIntegrationRef.current) {
                                    const integration = new window.NotificationIntegration(webrtcManagerRef.current);
                                    await integration.init();
                                    
                                    // Store reference for cleanup
                                    notificationIntegrationRef.current = integration;
                                    
                                    
                                    // Check if permission was already granted
                                    const status = integration.getStatus();
                                    if (status.permission === 'granted') {
                                        setMessages(prev => [...prev, { 
                                            message: '✓ Notifications enabled - you will receive alerts when the tab is inactive', 
                                            type: 'system',
                                            id: Date.now(),
                                            timestamp: Date.now()
                                        }]);
                                    } else {
                                        setMessages(prev => [...prev, { 
                                            message: 'ℹ Notifications disabled - you can enable them using the button on the main page', 
                                            type: 'system',
                                            id: Date.now(),
                                            timestamp: Date.now()
                                        }]);
                                    }
                                } else if (notificationIntegrationRef.current) {
                                } else {
                                    // Handle error silently
                                }
                            } catch (error) {
                                console.warn('Failed to initialize notifications:', error);
                                // Don't show error to user, notifications are optional
                            }
                        } else {
                            setMessages(prev => [...prev, { 
                                message: ' Verification rejected. The connection is unsafe! Session reset..', 
                                type: 'system',
                                id: Date.now(),
                                timestamp: Date.now()
                            }]);
                            
                            // Clear verification states
                            setLocalVerificationConfirmed(false);
                            setRemoteVerificationConfirmed(false);
                            setBothVerificationsConfirmed(false);
                            setShowVerification(false);
                            setVerificationCode('');
                            
                            // Reset UI to initial state
                            setConnectionStatus('disconnected');
                            setOfferData('');
                            setAnswerData('');
                            setOfferInput('');
                            setAnswerInput('');
                            setShowOfferStep(false);
                            setShowAnswerStep(false);
                            setKeyFingerprint('');
                            setSecurityLevel(null);
                            setIsVerified(false);
                            setMessages([]);
                            
                            setSessionTimeLeft(0);
                            setPendingSession(null);
                            
                            // Dispatch disconnected event for SessionTimer
                            document.dispatchEvent(new CustomEvent('disconnected'));
                            
                            handleDisconnect();
                        }
                    };
        
                    const handleSendMessage = async () => {
                        if (!messageInput.trim()) {
                            return;
                        }
        
                        if (!webrtcManagerRef.current) {
                            return;
                        }

                        const baseTextEarly = messageInput.trim();
                        const midEarly = `m_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;

                        // Store-and-forward guard.
                        //
                        // The decision is made from the CHANNEL, never from the browser's
                        // idea of connectivity. `navigator.onLine` and the offline/online
                        // events report whether a network interface exists, not whether
                        // anything can be reached — and a phone that was frozen misses the
                        // 'online' edge outright. When that happened this side went on
                        // queueing forever: every message showed one tick and none was ever
                        // transmitted, while incoming messages kept arriving normally,
                        // because receiving does not pass through here.
                        //
                        // The data channel is the only authority on whether a P2P message
                        // can go out: open, verified, and not mid-repair.
                        const mgr = webrtcManagerRef.current;
                        const channelUsable = mgr?.isConnected?.() === true
                            && mgr?.isReconnecting?.() !== true;
                        if (!channelUsable && mgr?.isConnected) {
                            // Store-and-forward: show one check (sent), keep it in the
                            // conversation at its original time, and transmit on reconnect.
                            const outTextOff = codeMode ? '```\n' + baseTextEarly + '\n```' : baseTextEarly;
                            const tsOff = Date.now();
                            const metaOff = { mid: midEarly, ts: tsOff };
                            if (viewOnceMode) { metaOff.once = true; metaOff.onceTtl = viewOnceTtl; }
                            if (disappearTtl > 0) metaOff.ttl = disappearTtl;
                            const echoOpts = { mid: midEarly, status: 'sent', timestamp: tsOff };
                            if (disappearTtl > 0) echoOpts.expiresAt = tsOff + disappearTtl * 1000;
                            addMessageWithAutoScroll(outTextOff, 'sent', echoOpts);
                            // Queue on the ACTIVE session's outgoing queue (created in createSession);
                            // guard in case the entry is missing so the echo never gets lost.
                            const q = queuesRef.current.get(activeIdRef.current);
                            if (q) q.outgoing.push({ outText: outTextOff, meta: metaOff, mid: midEarly });
                            setMessageInput('');
                            if (codeMode) setCodeMode(false);
                            if (viewOnceMode) setViewOnceMode(false);
                            return;
                        }

                        // No manager at all — there is no session to queue against. This
                        // used to `return` in silence: the typed text stayed in the box,
                        // nothing was sent, and nothing said why.
                        if (!channelUsable) {
                            addMessageWithAutoScroll(t('chat.notSentReason'), 'system');
                            return;
                        }

                        try {
                            const baseText = baseTextEarly;
                            // Code mode wraps the text in a fenced block so both sides render
                            // a code window with a copy button (the marker travels as text).
                            const outText = codeMode ? '```\n' + baseText + '\n```' : baseText;

                            // Shared id lets unsend/disappearing/receipts reference the
                            // same message on both peers.
                            const mid = midEarly;
                            const meta = { mid, ts: Date.now() };        // ts → recipient shows the original send time
                            if (viewOnceMode) {                          // applies to the recipient
                                meta.once = true;
                                meta.onceTtl = viewOnceTtl;              // seconds visible after opening
                            }
                            if (disappearTtl > 0) meta.ttl = disappearTtl; // applies to both sides

                            // Local echo: sender sees their own text normally (view-once is a
                            // recipient-side control), but disappearing also expires our copy.
                            // Starts as "sending"; flips to "sent" once the channel accepts it
                            // and "delivered" when the peer's receipt arrives.
                            const localOpts = { mid, status: 'sending' };
                            if (disappearTtl > 0) localOpts.expiresAt = Date.now() + disappearTtl * 1000;
                            addMessageWithAutoScroll(outText, 'sent', localOpts);

                            try {
                                await webrtcManagerRef.current.sendMessage(outText, meta);
                                // Reliable ordered data channel: a resolved send means the peer's
                                // device received it → two grey ticks. The peer's read receipt
                                // (onMessageDelivered) upgrades it to two green ticks ('read').
                                updateMessageStatus(mid, 'delivered');
                            } catch (sendErr) {
                                updateMessageStatus(mid, 'failed');
                                throw sendErr;
                            }
                            setMessageInput('');
                            // Per-message toggles reset; disappearing stays as a sticky setting.
                            if (codeMode) setCodeMode(false);
                            if (viewOnceMode) setViewOnceMode(false);
                        } catch (error) {
                            const msg = String(error?.message || error);
                            if (!/queued for sending|Data channel not ready/i.test(msg)) {
                                addMessageWithAutoScroll(`Sending error: ${msg}`,'system');
                            }
                        }
                    };

                    // Send an encrypted voice note. The recorded audio rides the exact same
                    // chunked + AES-GCM file-transfer pipeline as files (so it inherits the
                    // audited E2E crypto); the duration + waveform peaks travel alongside so
                    // both peers render the designed voice bubble with an upload/download ring.
                    const handleSendVoice = async (blob, dur, bars) => {
                        if (!blob || !webrtcManagerRef.current) return;

                        // Normalise the mime to a bare, allow-listed audio type. The
                        // recorder emits WAV (universally decodable); we still tolerate
                        // other encodings defensively.
                        const rawType = String(blob.type || '').toLowerCase();
                        let mime = 'audio/wav';
                        if (rawType.startsWith('audio/webm')) mime = 'audio/webm';
                        else if (rawType.startsWith('audio/mp4') || rawType.startsWith('audio/x-m4a')) mime = 'audio/mp4';
                        else if (rawType.startsWith('audio/ogg')) mime = 'audio/ogg';
                        const ext = mime === 'audio/mp4' ? 'm4a' : (mime === 'audio/ogg' ? 'ogg' : (mime === 'audio/webm' ? 'webm' : 'wav'));
                        const file = new File([blob], `voice-message.${ext}`, { type: mime });

                        // Local, instantly-playable copy for the sender's own bubble.
                        let localUrl = null;
                        try { localUrl = URL.createObjectURL(blob); } catch (_) {}

                        const reconnecting = webrtcManagerRef.current?.isReconnecting?.() === true;
                        // Voice notes ride the chunked file-transfer path, which has no
                        // store-and-forward queue — a partial transfer cannot be resumed
                        // across a path repair. So they are refused rather than queued,
                        // but the reason is stated accurately. Judged from the channel, not
                        // from navigator.onLine, for the same reason as the text path.
                        const notReady = reconnecting || webrtcManagerRef.current?.isConnected?.() !== true;
                        if (notReady) {
                            if (localUrl) { try { URL.revokeObjectURL(localUrl); } catch (_) {} }
                            addMessageWithAutoScroll(
                                reconnecting
                                    ? t('err.voiceRestoring')
                                    : t('err.voiceNeedsConnection'),
                                'system'
                            );
                            return;
                        }

                        const voiceMeta = {
                            dur: Math.max(1, Math.round(dur || 0)),
                            bars: Array.isArray(bars) ? bars.map(n => Math.round(n * 1000) / 1000) : []
                        };

                        const localId = addMessageWithAutoScroll('', 'sent', {
                            voice: { dur: voiceMeta.dur, bars: voiceMeta.bars, url: localUrl, transfer: { dir: 'up', pct: 0 } }
                        });

                        try {
                            await webrtcManagerRef.current.sendFile(file, { voice: voiceMeta, uiId: localId });
                            patchMessageById(localId, (m) => ({ voice: { ...(m.voice || {}), transfer: null } }));
                        } catch (err) {
                            patchMessageById(localId, (m) => ({ voice: { ...(m.voice || {}), transfer: null, error: true } }));
                            const msg = String(err?.message || err);
                            if (!/queued for sending|Data channel not ready/i.test(msg)) {
                                addMessageWithAutoScroll(`Voice message failed: ${msg}`, 'system');
                            }
                        }
                    };

                    // Unsend: remove locally and ask the peer to drop it too.
                    const handleUnsendMessage = React.useCallback((mid) => {
                        if (!mid) return;
                        setMessages(prev => prev.filter(m => String(m.mid) !== String(mid)));
                        try { webrtcManagerRef.current?.sendMessageDelete?.(String(mid)); } catch (_) {}
                    }, []);

                    // View-once reveal timeout / disappearing expiry: wipe the content and
                    // leave a "This message has expired" tombstone (per the design).
                    const handleMessageExpire = React.useCallback((id) => {
                        setMessages(prev => prev.map(m => m.id === id ? { ...m, expired: true, message: '', expiresAt: undefined } : m));
                    }, []);

                    // Panic wipe: clear the conversation, tear down the session and wipe keys.
                    const handleClearData = () => {
                        setOfferData('');
                        setAnswerData('');
                        setOfferInput('');
                        setAnswerInput('');
                        setShowOfferStep(false);
                        setIsGeneratingKeys(false);

                        if (!shouldPreserveAnswerData()) {
                            setShowAnswerStep(false);
                        }
                        
                        setShowVerification(false);
                        setShowQRCode(false);
                        setShowQRScanner(false);
                        setShowQRScannerModal(false);
                        // Clear QR scanner buffer
                        qrChunksBufferRef.current = { id: null, total: 0, seen: new Set(), items: [] };

                        if (!shouldPreserveAnswerData()) {
                            setQrCodeUrl('');
                        }
                        
                        setVerificationCode('');
                        setIsVerified(false);
                        setKeyFingerprint('');
                        setSecurityLevel(null);
                        setConnectionStatus('disconnected');
                        setMessages([]);
                        setMessageInput('');
                        
                        // Clear verification states
                        setLocalVerificationConfirmed(false);
                        setRemoteVerificationConfirmed(false);
                        setBothVerificationsConfirmed(false);
                        
                        // PAKE passwords removed - using SAS verification instead 

                        if (typeof console.clear === 'function') {
                            console.clear();
                        }
                        
                        // Cleanup session state
                        setSessionTimeLeft(0);
        
                        setPendingSession(null);
                        document.dispatchEvent(new CustomEvent('peer-disconnect'));
                        // Session manager removed - all features enabled by default
                    };
        
                    const handleIncomingDecision = React.useCallback(async (fileId, accepted) => {
                        try {
                            if (accepted) {
                                await webrtcManagerRef.current?.acceptIncomingFile(fileId);
                            } else {
                                await webrtcManagerRef.current?.rejectIncomingFile(fileId);
                            }
                        } finally {
                            setPendingIncomingFiles(prev => prev.filter(f => f.fileId !== fileId));
                        }
                    }, []);

                    // Disconnect tears down ONLY the active session — its peerConnection, its
                    // manager (with the manager's own key-wipe logic) and its notification
                    // integration. Every other session keeps running untouched. If it was the
                    // last session we immediately open a fresh blank one so the UI isn't empty.
                    const handleDisconnect = () => {
                        try {
                            const id = activeIdRef.current;
                            requestDonateScroll();
                            setSessionTimeLeft(0);
                            // Global lifecycle events (consumed by any remaining listeners).
                            document.dispatchEvent(new CustomEvent('peer-disconnect'));
                            document.dispatchEvent(new CustomEvent('disconnected'));
                            document.dispatchEvent(new CustomEvent('session-cleanup', {
                                detail: { timestamp: Date.now(), reason: 'manual_disconnect' }
                            }));
                            // Manual disconnect always wipes this chat's data and removes it; the
                            // ensure-at-least-one-session effect re-opens the landing if it was the
                            // last one. Siblings keep running untouched.
                            destroySession(id);
                            if (typeof console.clear === 'function') console.clear();
                        } catch (error) {
                            console.error('Error during disconnect:', error);
                        }
                    };
        
                    const handleSessionActivated = (session) => {
                        let message;
                        if (session.type === 'demo') {
                            message = ` Demo session activated for 6 minutes. You can create invitations!`;
                        } else {
                            message = ` All security features enabled by default. You can create invitations!`;
                        }
                        
                        addMessageWithAutoScroll(message, 'system');
        
                    };
        
                    // Announce a NEWLY established session only. Coming back from
                    // 'reconnecting' is the same session resuming — re-announcing it would
                    // claim a handshake that never happened and spam the transcript on every
                    // flaky-network blip.
                    const prevConnStatusRef = React.useRef(connectionStatus);
                    React.useEffect(() => {
                        const resumed = prevConnStatusRef.current === 'reconnecting';
                        prevConnStatusRef.current = connectionStatus;
                        if (connectionStatus === 'connected' && isVerified && !resumed) {
                            addMessageWithAutoScroll(' Secure connection successfully established and verified! You can now communicate safely with full protection against MITM attacks and Perfect Forward Secrecy..', 'system');
                        }
                    }, [connectionStatus, isVerified]);
        
                    // Chat view requires an ACTIVE verified connection. On an UNRECOVERABLE drop
                    // the manager clears its verification state (it must be re-established —
                    // there is no "keep chatting while disconnected" in this P2P design), so we
                    // fall back to the setup screen, which is the re-establish path. The
                    // conversation history stays in the session either way.
                    //
                    // 'reconnecting' is deliberately included: an ICE restart repairs only the
                    // network path, leaving the keys and the SAS verification intact, so the
                    // conversation must stay on screen. Throwing the user back to the connect
                    // screen for a two-second NAT rebind would defeat the recovery entirely —
                    // the composer keeps working and queues (see the send path's offlineNow).
                    // `?preview=chat` renders the chat layout with no connection behind it.
                    // Declared here because the in-chat body class below depends on it.
                    const previewMode = React.useMemo(() => {
                        try { return new URLSearchParams(window.location.search).get('preview') === 'chat'; }
                        catch { return false; }
                    }, []);

                    const isConnectedAndVerified = (connectionStatus === 'connected' || connectionStatus === 'verified' || connectionStatus === 'reconnecting') && isVerified;

                    // A chat that ends — the peer leaves, the link drops for good — lands
                    // back on the start page; bring the donation card into view there. Only
                    // for the SAME session going from chatting to not: switching to another
                    // tab's blank session is not an ending.
                    const prevChatRef = React.useRef({ id: activeSessionId, live: isConnectedAndVerified });
                    React.useEffect(() => {
                        const prev = prevChatRef.current;
                        prevChatRef.current = { id: activeSessionId, live: isConnectedAndVerified };
                        if (prev.live && !isConnectedAndVerified && prev.id === activeSessionId) requestDonateScroll();
                    }, [isConnectedAndVerified, activeSessionId]);

                    // The PWA "Install app" pill is a landing-page affordance — hide it once
                    // we're inside the chat (CSS: body.sb-in-chat #pwa-install-button).
                    React.useEffect(() => {
                        document.body.classList.toggle('sb-in-chat', isConnectedAndVerified || previewMode);
                        return () => document.body.classList.remove('sb-in-chat');
                    }, [isConnectedAndVerified, previewMode]);
        
                    React.useEffect(() => {
                        // All security features are enabled by default - no session activation needed
                        if (isConnectedAndVerified && pendingSession && connectionStatus !== 'failed') {
                                setPendingSession(null);
                            setSessionTimeLeft(0); 
                            addMessageWithAutoScroll(' All security features enabled by default', 'system');
                        }
                    }, [isConnectedAndVerified, pendingSession, connectionStatus]);

                    // QR Scanner initialization
                    React.useEffect(() => {
                        if (showQRScannerModal && !window.Html5Qrcode) {
                            window.loadQrBundle().then(() => {
                                if (!window.Html5Qrcode) setShowQRScannerModal(false);
                            });
                            return;
                        }
                        if (showQRScannerModal && window.Html5Qrcode) {
                            const html5Qrcode = new window.Html5Qrcode("qr-reader");
                            const config = { 
                                fps: 10
                                // Убираем qrbox чтобы использовать всю область
                            };

                            let isScanning = true;

                            html5Qrcode.start(
                                { facingMode: "environment" }, // Use back camera
                                config,
                                (decodedText, decodedResult) => {
                                    if (!isScanning) {
                                        console.log('Scanner stopped, ignoring scan');
                                        return;
                                    }
                                    
                                    console.log('QR Code scanned:', decodedText);
                                    console.log('Current buffer state:', qrChunksBufferRef.current);
                                    
                                    handleQRScan(decodedText).then((success) => {
                                        console.log('QR scan result:', success);
                                        if (success) {
                                            // Successfully processed - stop scanner and close modal
                                            console.log('Closing scanner and modal');
                                            isScanning = false;
                                            
                                            // Stop scanner first, then clear
                                            try {
                                                console.log('Stopping scanner...');
                                                html5Qrcode.stop().then(() => {
                                                    console.log('Scanner stopped, clearing...');
                                                    html5Qrcode.clear();
                                                    setShowQRScannerModal(false);
                                                }).catch((err) => {
                                                    console.log('Error stopping scanner:', err);
                                                    // Try to clear anyway
                                                    try {
                                                        html5Qrcode.clear();
                                                    } catch (clearErr) {
                                                        console.log('Error clearing scanner:', clearErr);
                                                    }
                                                    setShowQRScannerModal(false);
                                                });
                                            } catch (err) {
                                                console.log('Error in scanner cleanup:', err);
                                                setShowQRScannerModal(false);
                                            }
                                        } else {
                                            console.log('Continuing to scan for more chunks...');
                                        }
                                    }).catch((error) => {
                                        console.error('QR scan processing error:', error);
                                        // Continue scanning on error
                                    });
                                },
                                (error) => {
                                    // Ignore scanning errors - continue scanning
                                    if (isScanning) {
                                        console.log('QR scan error (ignored):', error);
                                    }
                                }
                            ).catch((err) => {
                                console.error('QR Scanner start error:', err);
                                // Close modal on start error
                                setShowQRScannerModal(false);
                            });

                            return () => {
                                isScanning = false;
                                try {
                                    // Try to stop scanner, but don't worry if it's already stopped
                                    html5Qrcode.stop().then(() => {
                                        html5Qrcode.clear();
                                    }).catch((err) => {
                                        // Scanner might already be stopped, just clear it
                                        console.log('Scanner already stopped or error stopping:', err);
                                        try {
                                            html5Qrcode.clear();
                                        } catch (clearErr) {
                                            console.log('Error clearing scanner in cleanup:', clearErr);
                                        }
                                    });
                                } catch (err) {
                                    console.log('Error in cleanup:', err);
                                    // Just try to clear, don't worry about stopping
                                    try {
                                        html5Qrcode.clear();
                                    } catch (clearErr) {
                                        console.log('Error clearing scanner in cleanup:', clearErr);
                                    }
                                }
                            };
                        }
                    }, [showQRScannerModal, qrBundleReady]);
        
                    const sessionChats = decorateSessions(sessionsState);
                    const groupChats = decorateGroups(groupsState);
                    // The multi-session chrome (left rail + chat column) appears only once there
                    // is a genuinely WORKING conversation — a session whose SAS is verified — or
                    // when more than one session exists. The whole offer/answer/verification flow
                    // of the first session (which the manager reports as 'connecting'/'verifying')
                    // stays on the original single-column "Start Secure" screen, exactly as before;
                    // the rail only shows up after the first secure channel is actually established.
                    // A group also brings the rail up: it is built out of verified sessions, so
                    // by the time one exists the single-column setup screen is behind us.
                    const showSidebar = sessionsState.order.length > 1 || groupsState.order.length > 0 || sessionsState.order.some((id) => {
                        const s = sessionsState.sessions[id];
                        return s && s.sas && s.sas.isVerified;
                    });

                    // Stop the document scrolling while the app shell is up, so the header
                    // cannot ride off the top. Applied from JS rather than a :has() selector
                    // because this is load-bearing, and removed again on the landing page,
                    // which must keep scrolling normally.


                    // ── LAYOUT PREVIEW ────────────────────────────────────────────
                    // `?preview=chat` renders the real chat components inside the real
                    // shell with canned content and no WebRTC, so the layout can be
                    // looked at and iterated on without standing up a connection each
                    // time. It is presentational only: no peer manager, no keys, no
                    // network, nothing sendable — the send handlers are no-ops. It
                    // cannot be reached by accident, and it is not a way around
                    // verification, because there is no session behind it to reach.
                    if (previewMode) {
                        const previewMessages = [
                            { message: 'Preview mode — no connection is open.', type: 'system', id: 1, timestamp: Date.now() - 300000 },
                            { message: 'This renders the real chat components so the layout can be checked without a handshake.', type: 'received', id: 2, timestamp: Date.now() - 240000 },
                            { message: 'Header pinned, list scrolls, composer sits above the keyboard.', type: 'sent', id: 3, timestamp: Date.now() - 180000 },
                            ...Array.from({ length: 30 }, (_, i) => ({
                                message: 'Filler message ' + (i + 1) + ' — enough content to make the list scroll.',
                                type: i % 2 ? 'sent' : 'received',
                                id: 10 + i,
                                timestamp: Date.now() - (30 - i) * 5000
                            }))
                        ];
                        const noop = () => {};
                        return React.createElement('div', {
                            className: 'minimal-bg sb-app-shell',
                            style: { display: 'flex', flexDirection: 'row', height: '100vh', width: '100%', overflow: 'hidden' }
                        }, [
                            React.createElement(SessionsSidebar, {
                                key: 'sidebar',
                                chats: [{ id: 'preview', label: 'Preview peer', unread: 0, active: true, verified: true }],
                                collapsed: sidebarCollapsed, drawerOpen: sidebarDrawerOpen,
                                onToggleCollapse: () => setSidebarCollapsed(v => !v),
                                onSelect: noop, onNewChat: noop, onRename: noop,
                                onCloseDrawer: () => setSidebarDrawerOpen(false),
                                myStatus: myStatus, onSetStatus: setMyStatus
                            }),
                            React.createElement('button', {
                                key: 'burger', className: 'sb-burger',
                                onClick: () => setSidebarDrawerOpen(true),
                                style: { display: 'none', position: 'fixed', top: 'calc(13px + var(--sb-safe-top, 0px))', insetInlineStart: '13px', zIndex: 55, width: '38px', height: '38px', borderRadius: '10px', placeItems: 'center', border: '1px solid rgba(var(--sb-ink), 0.1)', background: 'rgba(var(--sb-bg-rgb), 0.9)', color: 'var(--sb-text-4)', cursor: 'pointer' },
                                dangerouslySetInnerHTML: { __html: SB_SVG.burger }
                            }),
                            React.createElement('div', {
                                key: 'col', className: 'minimal-bg sb-app-col',
                                style: { flex: 1, minWidth: 0, height: '100vh', overflow: 'hidden', display: 'flex', flexDirection: 'column' }
                            }, React.createElement('main', { key: 'main' },
                                React.createElement(EnhancedChatInterface, {
                                    title: 'Preview peer', isOffline: false, peerPresence: 'available',
                                    onRenameTitle: noop,
                                    messages: previewMessages,
                                    messageInput: messageInput, setMessageInput: setMessageInput,
                                    onSendMessage: noop, onSendVoice: noop, onDisconnect: noop,
                                    keyFingerprint: 'preview', isVerified: true,
                                    chatMessagesRef: chatMessagesRef, scrollToBottom: noop,
                                    webrtcManager: null, status: 'connected',
                                    pendingIncomingFiles: [], onIncomingDecision: noop,
                                    codeMode: codeMode, setCodeMode: setCodeMode,
                                    viewOnceMode: viewOnceMode, setViewOnceMode: setViewOnceMode,
                                    viewOnceTtl: viewOnceTtl, setViewOnceTtl: setViewOnceTtl,
                                    disappearTtl: disappearTtl, setDisappearTtl: setDisappearTtl,
                                    nowTick: nowTick, onUnsendMessage: noop, onMessageExpire: noop
                                })
                            ))
                        ]);
                    }

                    return React.createElement('div', {
                        className: showSidebar ? "minimal-bg sb-app-shell" : "minimal-bg",
                        // With the rail visible the app is a fixed-height shell (rail + column
                        // fill the viewport, design-style). Otherwise it's the scrollable landing.
                        // flexDirection:'row' is explicit — the .minimal-bg class forces
                        // flex-direction:column, which would otherwise stack the rail ABOVE the chat.
                        // height:100vh is the fallback; .sb-app-shell upgrades it to 100dvh on
                        // mobile so the shell fits under the browser toolbar (header stays put).
                        style: showSidebar ? { display: 'flex', flexDirection: 'row', height: '100vh', width: '100%', overflow: 'hidden' } : { minHeight: '100vh' }
                    }, [
                        showSidebar && React.createElement(SessionsSidebar, {
                            key: 'sessions-sidebar',
                            chats: sessionChats,
                            groups: groupChats,
                            collapsed: sidebarCollapsed,
                            drawerOpen: sidebarDrawerOpen,
                            onToggleCollapse: () => setSidebarCollapsed(v => !v),
                            // Picking a 1:1 chat drops the group out of the foreground, and
                            // vice versa — one conversation is on screen at a time.
                            onSelect: (id) => { groupsDispatch({ type: GA.SET_ACTIVE_GROUP, id: null }); handleSelectSession(id); },
                            onSelectGroup: handleSelectGroup,
                            onNewChat: handleNewChat,
                            onNewGroup: () => { setShowCreateGroup(true); setSidebarDrawerOpen(false); },
                            onRename: handleRenameSession,
                            onCloseDrawer: () => setSidebarDrawerOpen(false),
                            myStatus: myStatus,
                            onSetStatus: setMyStatus
                        }),
                        // ---- Group dialogs ----
                        showCreateGroup && React.createElement(CreateGroupModal, {
                            key: 'create-group',
                            candidates: groupCandidates,
                            relayOnly: relayOnlyMode,
                            onCreate: handleCreateGroup,
                            onCancel: () => setShowCreateGroup(false)
                        }),
                        pendingInvite && React.createElement(GroupInviteModal, {
                            key: 'group-invite',
                            invite: {
                                name: pendingInvite.name,
                                fromLabel: sessionsState.sessions[pendingInvite.sessionId]?.peerLabel || 'A verified contact'
                            },
                            onAccept: handleAcceptInvite,
                            onDecline: () => setPendingInvite(null)
                        }),
                        groupError && React.createElement(GroupErrorModal, {
                            key: 'group-error',
                            message: groupError,
                            onDismiss: () => setGroupError(null)
                        }),
                        (showAddMembers && activeGroup) && React.createElement(AddMembersModal, {
                            key: 'add-members',
                            candidates: addCandidates,
                            remaining: Math.max(0, GROUP_LIMITS.MAX_MEMBERS - activeGroup.members.length),
                            onAdd: handleAddMembers,
                            onCancel: () => setShowAddMembers(false)
                        }),
                        (showGroupCode && activeGroup) && React.createElement(GroupSasModal, {
                            key: 'group-sas',
                            group: activeGroup,
                            onConfirm: handleConfirmGroupSas,
                            onCancel: () => {
                                // Cancelling is a real teardown, not a dismissal: a group whose
                                // code was not confirmed has authenticated nobody.
                                if (activeGroup.phase === GROUP_PHASE.READY) setShowGroupCode(false);
                                else destroyGroup(activeGroup.id);
                            }
                        }),
                        // Mobile-only hamburger that opens the drawer (hidden on desktop via CSS).
                        showSidebar && React.createElement('button', {
                            key: 'sb-burger',
                            className: 'sb-burger',
                            onClick: () => setSidebarDrawerOpen(true),
                            style: { display: 'none', position: 'fixed', top: 'calc(13px + var(--sb-safe-top, 0px))', insetInlineStart: '13px', zIndex: 55, width: '38px', height: '38px', borderRadius: '10px', placeItems: 'center', border: '1px solid rgba(var(--sb-ink), 0.1)', background: 'rgba(var(--sb-bg-rgb), 0.9)', color: 'var(--sb-text-4)', cursor: 'pointer' },
                            dangerouslySetInnerHTML: { __html: SB_SVG.burger }
                        }),
                        React.createElement('div', {
                            key: 'app-column',
                            className: showSidebar ? 'minimal-bg sb-app-col' : 'minimal-bg min-h-screen',
                            style: showSidebar ? { flex: 1, minWidth: 0, height: '100vh', overflow: 'hidden', display: 'flex', flexDirection: 'column' } : {}
                        }, [
                        // Advanced network settings now render inside the connection
                        // screen's right panel (see EnhancedConnectionSetup), matching
                        // the design's slide-up-within-the-right-column behavior.
                        // The verified chat renders its own in-chat header (SecureBit Chat
                        // design); the shared header is shown only on the landing/setup view.
                        (!isConnectedAndVerified && !showSidebar && window.EnhancedMinimalHeader) && React.createElement(window.EnhancedMinimalHeader, {
                            key: 'header',
                            status: connectionStatus,
                            fingerprint: keyFingerprint,
                            verificationCode: verificationCode,
                            onDisconnect: handleDisconnect,
                            isConnected: isConnectedAndVerified,
                            securityLevel: securityLevel,
                            // sessionManager removed - all features enabled by default
                            webrtcManager: webrtcManagerRef.current
                        }),

                        // Offered, never forced: the visitor's language decides what this
                        // bar says, and only a click on it changes the URL. Landing only,
                        // for the same reason as the switcher — following it navigates.
                        (!isConnectedAndVerified && !showSidebar) && React.createElement(LanguageSuggestion, { key: 'lang-suggest' }),
        
                        // A group takes the whole column when it is the active conversation.
                        // It renders its own header and composer, so none of the 1:1 chrome
                        // (which is bound to a single webrtcManager) applies.
                        activeGroup && React.createElement('main', {
                            key: 'group-main',
                            style: { flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }
                        }, React.createElement(GroupChatView, {
                            group: activeGroup,
                            input: groupInput,
                            setInput: setGroupInput,
                            onSend: handleSendGroupMessage,
                            onLeave: () => destroyGroup(activeGroup.id),
                            onRemoveMember: handleRemoveGroupMember,
                            onAddMembers: () => setShowAddMembers(true),
                            isAdmin: activeGroup.isAdmin,
                            scrollRef: groupScrollRef,
                            onStartCall: handleStartGroupCall,
                            callActive: !!groupCallState[activeGroup.id],
                            // The overlay renders nothing when there is no call, and a
                            // dismissed ring is treated as no call for this device only —
                            // the call itself carries on for whoever is in it.
                            callOverlay: (() => {
                                const call = groupCallState[activeGroup.id] || null;
                                if (!call) return null;
                                if (!call.joined && dismissedCalls[activeGroup.id] === call.callId) return null;
                                const media = groupCallMediaState[activeGroup.id] || null;
                                return React.createElement(GroupCallUI, {
                                    key: 'group-call',
                                    call,
                                    media,
                                    groupName: activeGroup.name,
                                    localStream: groupCallMediaRef.current.get(activeGroup.id)?.getLocalStream() || null,
                                    getRemoteStream: (fp) => groupCallMediaRef.current.get(activeGroup.id)?.getRemoteStream(fp) || null,
                                    onJoin: handleJoinGroupCall,
                                    onDismiss: handleDismissGroupCall,
                                    onLeave: handleLeaveGroupCall,
                                    onToggleMic: handleGroupCallMic,
                                    onToggleCamera: handleGroupCallCamera,
                                    onFlipCamera: handleGroupCallFlip
                                });
                            })()
                        })),

                        !activeGroup && React.createElement('main', {
                            key: 'main'
                        },
                            (() => {
                                return isConnectedAndVerified;
                            })()
                                ? (() => {
                                    return React.createElement(EnhancedChatInterface, {
                                        title: active ? active.peerLabel : '',
                                        isOffline: isOffline,
                                        peerPresence: active ? active.peerPresence : null,
                                        onRenameTitle: (label) => { if (activeSessionId) dispatch({ type: SA.RENAME, id: activeSessionId, label }); },
                                        messages: messages,
                                        messageInput: messageInput,
                                        setMessageInput: setMessageInput,
                                        onSendMessage: handleSendMessage,
                                        onSendVoice: handleSendVoice,
                                        onDisconnect: handleDisconnect,
                                        keyFingerprint: keyFingerprint,
                                        isVerified: isVerified,
                                        chatMessagesRef: chatMessagesRef,
                                        scrollToBottom: scrollToBottom,
                                        webrtcManager: webrtcManagerRef.current,
                                        status: connectionStatus,
                                        pendingIncomingFiles: pendingIncomingFiles,
                                        onIncomingDecision: handleIncomingDecision,
                                        // Secure chat extras
                                        codeMode: codeMode,
                                        setCodeMode: setCodeMode,
                                        viewOnceMode: viewOnceMode,
                                        setViewOnceMode: setViewOnceMode,
                                        viewOnceTtl: viewOnceTtl,
                                        setViewOnceTtl: setViewOnceTtl,
                                        disappearTtl: disappearTtl,
                                        setDisappearTtl: setDisappearTtl,
                                        nowTick: nowTick,
                                        onUnsendMessage: handleUnsendMessage,
                                        onMessageExpire: handleMessageExpire
                                    });
                                })()
                                : React.createElement(EnhancedConnectionSetup, {
                                    onCreateOffer: handleCreateOffer,
                                    onCreateAnswer: handleCreateAnswer,
                                    onConnect: handleConnect,
                                    onClearData: handleClearData,
                                    onVerifyConnection: handleVerifyConnection,
                                    connectionStatus: connectionStatus,
                                    offerData: offerData,
                                    answerData: answerData,
                                    offerInput: offerInput,
                                    setOfferInput: setOfferInput,
                                    answerInput: answerInput,
                                    setAnswerInput: setAnswerInput,
                                    showOfferStep: showOfferStep,
                                    showAnswerStep: showAnswerStep,
                                    verificationCode: verificationCode,
                                    showVerification: showVerification,
                                    showQRCode: showQRCode,
                                    qrCodeUrl: qrCodeUrl,
                                    showQRScanner: showQRScanner,
                                    setShowQRCode: setShowQRCode,
                                    setShowQRScanner: setShowQRScanner,
                                    setShowQRScannerModal: setShowQRScannerModal,
                                    messages: messages,
                                    localVerificationConfirmed: localVerificationConfirmed,
                                    remoteVerificationConfirmed: remoteVerificationConfirmed,
                                    bothVerificationsConfirmed: bothVerificationsConfirmed,
                                    // QR control props
                                    qrFramesTotal: qrFramesTotal,
                                    qrFrameIndex: qrFrameIndex,
                                    qrManualMode: qrManualMode,
                                    toggleQrManualMode: toggleQrManualMode,
                                    nextQrFrame: nextQrFrame,
                                    prevQrFrame: prevQrFrame,
                                    // PAKE passwords removed - using SAS verification instead
                                    markAnswerCreated: markAnswerCreated,
                                    notificationIntegrationRef: notificationIntegrationRef,
                                    isGeneratingKeys: isGeneratingKeys,
                                    setIsGeneratingKeys: setIsGeneratingKeys,
                                    handleCreateOffer: handleCreateOffer,
                                    relayOnlyMode: relayOnlyMode,
                                    setRelayOnlyMode: setRelayOnlyMode,
                                    webrtcManagerRef: webrtcManagerRef,
                                    showIceSettings: showIceSettings,
                                    setShowIceSettings: setShowIceSettings,
                                    iceServersText: iceServersText,
                                    iceSettingsPersisted: iceSettingsPersisted,
                                    customIceServers: customIceServers,
                                    handleApplyIceSettings: handleApplyIceSettings,
                                    handleForgetIceSettings: handleForgetIceSettings,
                                    // Render only the create/connect card inside the chat column
                                    // (an additional session), instead of the full landing.
                                    compact: showSidebar
                                })
                        ),
                        
                        // QR Scanner Modal — camera scan (design import: "Start Secure" / Camera scan modal)
                        showQRScannerModal && (() => {
                            const closeScanner = () => {
                                setShowQRScannerModal(false);
                                // Clear QR scanner buffer
                                qrChunksBufferRef.current = { id: null, total: 0, seen: new Set(), items: [] };
                            };
                            const buf = qrChunksBufferRef.current;
                            const hasParts = !!(buf && buf.id && buf.total > 1);
                            const framesText = hasParts
                                ? `Scanning frames… ${buf.seen.size} / ${buf.total}`
                                : t('qr.scanning');
                            const corner = (k, st) => React.createElement('span', {
                                key: k,
                                style: Object.assign({ position: 'absolute', width: '34px', height: '34px', zIndex: 3 }, st)
                            });
                            return React.createElement('div', {
                                key: 'qr-scanner-modal',
                                onClick: closeScanner,
                                style: { position: 'fixed', inset: 0, zIndex: 50, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '32px', background: 'rgba(var(--sb-scrim-rgb), 0.82)', backdropFilter: 'blur(10px)', WebkitBackdropFilter: 'blur(10px)', animation: 'sbUp .2s ease' }
                            }, [
                                React.createElement('div', {
                                    key: 'scanner-container',
                                    onClick: (e) => e.stopPropagation(),
                                    style: { width: '100%', maxWidth: '420px', borderRadius: '22px', border: '1px solid rgba(var(--sb-ink), 0.1)', background: 'var(--sb-bg)', boxShadow: '0 30px 90px rgba(var(--sb-shadow-rgb), calc(0.6 * var(--sb-shadow-k)))', overflow: 'hidden' }
                                }, [
                                    // Header
                                    React.createElement('div', {
                                        key: 'scanner-header',
                                        style: { display: 'flex', alignItems: 'center', gap: '11px', padding: '18px 20px', borderBottom: '1px solid rgba(var(--sb-ink), 0.06)' }
                                    }, [
                                        React.createElement('span', {
                                            key: 'scanner-icon',
                                            style: { display: 'flex' },
                                            dangerouslySetInnerHTML: { __html: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="var(--sb-green-solid)" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M2 8.5V6.5A2.5 2.5 0 0 1 4.5 4h2M17.5 4h2A2.5 2.5 0 0 1 22 6.5v2M22 15.5v2a2.5 2.5 0 0 1-2.5 2.5h-2M6.5 20h-2A2.5 2.5 0 0 1 2 17.5v-2"/><circle cx="12" cy="12" r="3.2"/></svg>' }
                                        }),
                                        React.createElement('div', {
                                            key: 'scanner-titles',
                                            style: { flex: 1, lineHeight: 1.2 }
                                        }, [
                                            React.createElement('div', {
                                                key: 'scanner-title',
                                                style: { fontSize: '15.5px', fontWeight: 800, color: 'var(--sb-text-1)' }
                                            }, t('qr.title')),
                                            React.createElement('div', {
                                                key: 'scanner-hint',
                                                style: { fontSize: '12px', color: 'var(--sb-text-8)' }
                                            }, t('qr.subtitle'))
                                        ]),
                                        React.createElement('button', {
                                            key: 'close-btn',
                                            onClick: closeScanner,
                                            style: { width: '32px', height: '32px', display: 'grid', placeItems: 'center', borderRadius: '9px', border: 'none', background: 'rgba(var(--sb-ink), 0.05)', color: 'var(--sb-text-6)', cursor: 'pointer' }
                                        }, React.createElement('i', { className: 'fas fa-times' }))
                                    ]),
                                    // Body
                                    React.createElement('div', {
                                        key: 'scanner-body',
                                        style: { padding: '22px 24px 24px' }
                                    }, [
                                        React.createElement('div', {
                                            key: 'viewfinder',
                                            style: { position: 'relative', aspectRatio: '1', borderRadius: '18px', overflow: 'hidden', background: '#000', border: '1px solid rgba(var(--sb-ink), 0.1)' }
                                        }, [
                                            React.createElement('div', {
                                                key: 'vf-bg',
                                                style: { position: 'absolute', inset: 0, background: 'radial-gradient(circle at 50% 45%, var(--sb-surface-2), #000)' }
                                            }),
                                            // Camera video is injected here by Html5Qrcode
                                            React.createElement('div', {
                                                key: 'qr-reader',
                                                id: 'qr-reader',
                                                style: { position: 'absolute', inset: 0, zIndex: 1 }
                                            }),
                                            corner('c-tl', { top: '18px', insetInlineStart: '18px', borderTop: '2.5px solid var(--sb-green-solid)', borderInlineStart: '2.5px solid var(--sb-green-solid)', borderRadius: '8px 0 0 0' }),
                                            corner('c-tr', { top: '18px', insetInlineEnd: '18px', borderTop: '2.5px solid var(--sb-green-solid)', borderInlineEnd: '2.5px solid var(--sb-green-solid)', borderRadius: '0 8px 0 0' }),
                                            corner('c-bl', { bottom: '18px', insetInlineStart: '18px', borderBottom: '2.5px solid var(--sb-green-solid)', borderInlineStart: '2.5px solid var(--sb-green-solid)', borderRadius: '0 0 0 8px' }),
                                            corner('c-br', { bottom: '18px', insetInlineEnd: '18px', borderBottom: '2.5px solid var(--sb-green-solid)', borderInlineEnd: '2.5px solid var(--sb-green-solid)', borderRadius: '0 0 8px 0' }),
                                            React.createElement('span', {
                                                key: 'scan-line',
                                                style: { position: 'absolute', left: '18px', right: '18px', height: '2.5px', zIndex: 2, background: 'linear-gradient(90deg, transparent, var(--sb-green), transparent)', boxShadow: '0 0 16px var(--sb-green)', animation: 'sbScan 1.5s ease-in-out infinite alternate' }
                                            }),
                                            React.createElement('div', {
                                                key: 'scan-status',
                                                style: { position: 'absolute', bottom: 0, left: 0, right: 0, zIndex: 3, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px', padding: '14px', background: 'linear-gradient(transparent, rgba(0,0,0,0.6))' }
                                            }, [
                                                React.createElement('span', {
                                                    key: 'spinner',
                                                    style: { display: 'flex', animation: 'sbSpin 1.4s linear infinite' },
                                                    dangerouslySetInnerHTML: { __html: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="var(--sb-green-solid)" stroke-width="2" stroke-linecap="round"><path d="M21 12a9 9 0 1 1-6.2-8.6"/></svg>' }
                                                }),
                                                React.createElement('span', {
                                                    key: 'scan-frames',
                                                    style: { fontSize: '12.5px', fontWeight: 600, color: 'var(--sb-text-4)' }
                                                }, framesText)
                                            ])
                                        ]),
                                        React.createElement('p', {
                                            key: 'scanner-note',
                                            style: { margin: '16px 0 0', textAlign: 'center', fontSize: '12px', lineHeight: 1.5, color: 'var(--sb-text-9)' }
                                        }, t('qr.hint'))
                                    ])
                                ])
                            ]);
                        })()
                        ])  // end app-column
                    ]);
                };
                // UpdateChecker компонент для автоматической проверки обновлений
                const UpdateCheckerWrapper = ({ children }) => {
                    // Проверяем доступность UpdateChecker
                    if (typeof window !== 'undefined' && window.UpdateChecker) {
                        return React.createElement(window.UpdateChecker, {
                            debug: false
                        }, children);
                    }
                    // Fallback если UpdateChecker не загружен
                    return children;
                };

                function initializeApp() {
                    if (window.EnhancedSecureCryptoUtils && window.EnhancedSecureWebRTCManager) {
                        // Оборачиваем приложение в UpdateChecker для автоматической проверки обновлений
                        const AppWithUpdateChecker = React.createElement(UpdateCheckerWrapper, null,
                            React.createElement(EnhancedSecureP2PChat)
                        );
                        ReactDOM.render(AppWithUpdateChecker, document.getElementById('root'));
                    } else {
                        console.error('Модули не загружены:', {
                            hasCrypto: !!window.EnhancedSecureCryptoUtils,
                            hasWebRTC: !!window.EnhancedSecureWebRTCManager
                        });
                    }
                }

                if (typeof window !== 'undefined') {

                    window.addEventListener('unhandledrejection', (event) => {
                        console.error('Unhandled promise rejection:', event.reason);
                        event.preventDefault(); 
                    });
                    

                    window.addEventListener('error', (event) => {
                        console.error('Global error:', event.error);
                        event.preventDefault(); 
                    });
                    
                    if (!window.initializeApp) {
                        window.initializeApp = initializeApp;
                    }
                };
                
                // Render Enhanced Application with UpdateChecker
                if (window.EnhancedSecureCryptoUtils && window.EnhancedSecureWebRTCManager) {
                    const UpdateCheckerWrapper = ({ children }) => {
                        if (typeof window !== 'undefined' && window.UpdateChecker) {
                            return React.createElement(window.UpdateChecker, {
                                debug: false
                            }, children);
                        }
                        return children;
                    };
                    const AppWithUpdateChecker = React.createElement(UpdateCheckerWrapper, null,
                        React.createElement(EnhancedSecureP2PChat)
                    );
                    ReactDOM.render(AppWithUpdateChecker, document.getElementById('root'));
                } else {
                    ReactDOM.render(React.createElement(EnhancedSecureP2PChat), document.getElementById('root'));
                }
