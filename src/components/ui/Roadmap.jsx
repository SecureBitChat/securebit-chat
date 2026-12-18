import { t, tList } from '../../i18n/index.js';
import milestones from '../../../config/roadmap.json';

const total = milestones.length;
const shipped = milestones.filter(d => ['released', 'current'].includes(d.status)).length;

function Milestone({ item: { v, k, status } }) {
    const current = status === 'current';
    const developing = status === 'dev';
    return (
        <li className={`sb-milestone is-${status}`} aria-current={current ? 'step' : undefined}>
            <details open={current}>
                <summary>
                    <span className="rm-version" dir="ltr">{v}</span>
                    <span className="rm-copy">
                        <strong>{t(`roadmap.${k}.title`)}</strong>
                        <span>{t(`roadmap.${k}.sub`)}</span>
                    </span>
                    <span className="rm-meta">
                        {developing && <span className="rm-working">{t('roadmap.status.dev')}</span>}
                        <span className="rm-date">{t(`roadmap.${k}.date`)}</span>
                    </span>
                </summary>
                <div className="rm-features">
                    <h3>{t('roadmap.keyFeatures')}</h3>
                    <ul>
                        {tList(`roadmap.${k}.features`).map((feature, i) =>
                            <li key={i}>{feature}</li>
                        )}
                    </ul>
                </div>
            </details>
        </li>
    );
}

function Roadmap() {
    return (
        <section className="sb-roadmap" id="roadmap" aria-labelledby="rm-title">
            <div className="rm-heading">
                <span>{t('roadmap.eyebrow')}</span>
                <h2 id="rm-title">{t('roadmap.heading')}</h2>
                <p>{t('roadmap.subheading')}</p>
            </div>
            <div className="rm-overview">
                <span>{t('roadmap.progress', { shipped, total })}</span>
                <div aria-hidden="true"><div style={{ width: `${100 * shipped / total}%` }} /></div>
                <span>{t('roadmap.upcoming', { upcoming: total - shipped })}</span>
            </div>
            <ol className="rm-timeline">
                {milestones.map(item => <Milestone key={item.k} item={item} />)}
            </ol>
        </section>
    );
}

window.Roadmap = Roadmap;
