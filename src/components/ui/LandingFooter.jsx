import mark from './footer-mark.json';
import guides from '../../../config/chat-guides.json';
import { t, currentLocale } from '../../i18n/index.js';

const slugs = Object.keys(guides);
const topics = slugs.filter(slug => !slug.startsWith('securebit-vs-'));
const comparisons = slugs.filter(slug => slug.startsWith('securebit-vs-'));

export function LandingFooter() {
    const footer = React.useRef(null);
    React.useEffect(() => {
        // Keep the fixed prompts available above the footer without covering its links.
        if (!window.IntersectionObserver) return;
        const observer = new IntersectionObserver(([entry]) => {
            document.body.classList.toggle('sb-footer-visible', entry.isIntersecting);
        });
        observer.observe(footer.current);
        return () => {
            observer.disconnect();
            document.body.classList.remove('sb-footer-visible');
        };
    }, []);
    const code = currentLocale();
    const base = code === 'en' ? '/' : '/' + code + '/';
    const guide = slug => {
        const label = t(`guides.${slug}`);
        const split = code === 'en' ? 'SecureBit '.length : label.lastIndexOf(' ') + 1;
        return <li key={slug}><a href={base + slug + '/'}>
            {label.startsWith('SecureBit ')
                ? <><span className="sbf-long">{label.slice(0, split)}</span>{label.slice(split)}</>
                : label}
        </a></li>;
    };
    const doc = key => t(`docs.${key}`);
    return <footer className="sbf sb-landing-footer" ref={footer}>
        <div className="sbf-wrap">
            <div className="sbf-grid">
                <nav className="sbf-features" aria-label={t('guides.title')}>
                    <p>{t('footer.features')}</p>
                    <ul>{topics.map(guide)}</ul>
                </nav>
                <nav className="sbf-compare" aria-label={t('guides.compare')}>
                    <p>{t('footer.compare')}</p>
                    <ul>{comparisons.map(guide)}</ul>
                </nav>
                <nav className="sbf-app" aria-label="SecureBit">
                    <p>SecureBit</p>
                    <ul>
                        <li><a className="sbf-open" href="#sb-connect">{t('footer.open')}</a></li>
                        <li><a href="/docs/" hrefLang="en">{doc('home')}</a></li>
                        <li><a href="/docs/faq/" hrefLang="en" aria-label={doc('faq')}>{t('footer.faq')}</a></li>
                    </ul>
                </nav>
            </div>
            <div className="sbf-bar">
                <span dir="ltr">© 2026 SecureBit.chat</span>
                <a href="#top">{t('footer.top')} ↑</a>
            </div>
            <svg className="sbf-mark" viewBox="-16 0 1032 220" aria-hidden="true" focusable="false">
              <defs>
                <linearGradient id="sbf-silver" gradientUnits="userSpaceOnUse" x1="0" y1="20" x2="0" y2="200"><stop className="s1" offset="0"/><stop className="s2" offset="1"/></linearGradient>
                <linearGradient id="sbf-orange" gradientUnits="userSpaceOnUse" x1="0" y1="20" x2="0" y2="200"><stop className="o1" offset="0"/><stop className="o2" offset="1"/></linearGradient>
              </defs>
              {/* Inter 800 outlines keep the wordmark independent of SVG text shaping and font loading. */}
              <path fill="url(#sbf-silver)" d={mark.silver} />
              <path fill="url(#sbf-orange)" d={mark.orange} />
            </svg>
        </div>
    </footer>;
}
