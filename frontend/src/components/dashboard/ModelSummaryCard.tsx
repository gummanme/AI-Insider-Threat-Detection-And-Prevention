/**
 * ModelSummaryCard — reusable stat card for displaying a single AI model's key metrics.
 * Shows an accent-coloured top border, icon, label, primary value and secondary meta info.
 */
import React from 'react';

interface StatItem {
  label: string;
  value: string | number;
  highlight?: boolean;
}

interface ModelSummaryCardProps {
  id: string;
  modelName: string;
  tag?: string;
  icon: React.ReactNode;
  accentColor: string;
  iconBg: string;
  stats: StatItem[];
  note?: string;
}

const ModelSummaryCard: React.FC<ModelSummaryCardProps> = ({
  id,
  modelName,
  tag,
  icon,
  accentColor,
  iconBg,
  stats,
  note,
}) => {
  return (
    <div
      id={id}
      className="stat-card animate-in"
      style={{ '--card-accent': accentColor, '--card-icon-bg': iconBg } as React.CSSProperties}
      role="region"
      aria-label={`${modelName} summary`}
    >
      <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', marginBottom: 14 }}>
        <div className="stat-card-icon">{icon}</div>
        {tag && (
          <span style={{
            fontSize: 10, fontWeight: 700, textTransform: 'uppercase' as const,
            letterSpacing: '0.06em', padding: '2px 6px', borderRadius: 4,
            background: `${accentColor}20`, color: accentColor,
            border: `1px solid ${accentColor}40`
          }}>
            {tag}
          </span>
        )}
      </div>

      <div style={{ fontSize: 12, fontWeight: 700, textTransform: 'uppercase' as const, letterSpacing: '0.07em', color: 'var(--text-dim)', marginBottom: 10 }}>
        {modelName}
      </div>

      <div style={{ display: 'flex', flexDirection: 'column' as const, gap: 8 }}>
        {stats.map((stat, i) => (
          <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{stat.label}</span>
            <span style={{
              fontSize: stat.highlight ? 20 : 13,
              fontWeight: stat.highlight ? 700 : 600,
              color: stat.highlight ? accentColor : 'var(--text)',
            }}>
              {stat.value}
            </span>
          </div>
        ))}
      </div>

      {note && (
        <div style={{ marginTop: 12, fontSize: 11, color: 'var(--text-dim)', paddingTop: 10, borderTop: '1px solid var(--border)' }}>
          {note}
        </div>
      )}
    </div>
  );
};

export default ModelSummaryCard;
