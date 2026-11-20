/**
 * ModelAnalytics — AI Model Results & Visualization Dashboard Page.
 *
 * Sections:
 *  1. Model Summary Cards
 *  2. Anomaly Detection Comparison (bar chart)
 *  3. Final Risk Distribution (donut chart)
 *  4. Model Agreement (bar chart)
 *  5. Evaluation Metrics
 *  6. Top Suspicious Users (table)
 *  7. Score Distribution / Training Curves
 *
 * IMPORTANT:
 *  - Anomaly rates are NOT classification accuracy.
 *  - These are flag rates from the original pipeline, not accuracy. Label-based evaluation against the CERT
 *    answer files is in results/metrics/phase2.json (paper), so accuracy is not shown here.
 *  - All data sourced from backend GET /api/v1/analytics/models.
 */
import React, { useState } from 'react';
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip,
  ResponsiveContainer, PieChart, Pie, Cell, Legend,
  LineChart, Line, ReferenceLine,
} from 'recharts';
import { useModelAnalytics } from '../hooks/useModelAnalytics';
import ModelSummaryCard from '../components/dashboard/ModelSummaryCard';
import type { TopSuspiciousUser } from '../types';

// ---- Design tokens ----
const COLORS = {
  primary:  '#7c3aed',
  accent:   '#06b6d4',
  success:  '#10b981',
  warning:  '#f59e0b',
  danger:   '#ef4444',
  muted:    '#94a3b8',
  dim:      '#64748b',
  surface2: '#16213e',
  border:   '#2a2a4a',
};

const RISK_COLORS: Record<string, string> = {
  LOW:      COLORS.success,
  MEDIUM:   COLORS.warning,
  HIGH:     COLORS.danger,
  CRITICAL: '#dc2626',
};

// ---- SVG Icon components (no icon library needed) ----
const IFIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.22 4.22l2.12 2.12M17.66 17.66l2.12 2.12M2 12h3M19 12h3M4.22 19.78l2.12-2.12M17.66 6.34l2.12-2.12"/>
  </svg>
);
const LSTMIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <path d="M22 12h-4l-3 9L9 3l-3 9H2"/>
  </svg>
);
const GNNIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/>
    <line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/>
  </svg>
);
const FusionIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <path d="M12 2L2 7l10 5 10-5-10-5z"/>
    <path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/>
  </svg>
);
const AlertIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
    <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
  </svg>
);
const RefreshIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/>
    <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>
  </svg>
);

// ---- Custom Recharts Tooltip ----
const CustomTooltip = ({ active, payload, label }: any) => {
  if (!active || !payload?.length) return null;
  return (
    <div className="custom-tooltip">
      <div className="custom-tooltip-label">{label}</div>
      {payload.map((p: any, i: number) => (
        <div key={i} className="custom-tooltip-value" style={{ color: p.color }}>
          {typeof p.value === 'number' && p.value > 1000
            ? p.value.toLocaleString()
            : p.value}
          {p.name === 'Anomaly Rate (%)' ? '%' : ''}
        </div>
      ))}
    </div>
  );
};

// ---- Helper: format large numbers ----
const fmt = (n: number) => n.toLocaleString();
const fmtPct = (n: number) => `${n.toFixed(2)}%`;
const fmtNum = (n: number, dp = 4) => n.toFixed(dp);

// ---- Risk badge ----
const RiskBadge: React.FC<{ level: string }> = ({ level }) => (
  <span className={`risk-badge risk-badge-${level}`}>{level}</span>
);

// ---- Rank badge ----
const RankBadge: React.FC<{ rank: number }> = ({ rank }) => (
  <span className={`rank-badge rank-badge-${rank <= 3 ? rank : ''}`}>{rank}</span>
);

// ============================================================
// Main Page Component
// ============================================================
const ModelAnalytics: React.FC = () => {
  const { data, loading, error, refetch } = useModelAnalytics();
  const [activeMetricsTab, setActiveMetricsTab] = useState<'isolation_forest' | 'lstm' | 'gnn' | 'fusion'>('isolation_forest');

  // ---- Loading state ----
  if (loading) {
    return (
      <div className="loading-container" id="analytics-loading">
        <div className="spinner" aria-label="Loading analytics data" />
        <span className="loading-text">Loading AI Model Analytics…</span>
      </div>
    );
  }

  // ---- Error state ----
  if (error || !data) {
    return (
      <div className="error-container" id="analytics-error">
        <div className="error-icon"><AlertIcon /></div>
        <div className="error-title">Failed to Load Analytics</div>
        <div className="error-message">{error ?? 'No data returned from the server.'}</div>
        <button
          id="analytics-retry-btn"
          onClick={refetch}
          style={{
            marginTop: 16, padding: '8px 20px', background: 'var(--primary)',
            color: 'white', border: 'none', borderRadius: 'var(--radius-md)',
            cursor: 'pointer', fontWeight: 600, fontSize: 13,
          }}
        >
          Retry
        </button>
      </div>
    );
  }

  const { isolation_forest: IF, lstm: LSTM, gnn: GNN, fusion } = data;

  // ---- Section 2: Anomaly comparison data ----
  const anomalyCompData = [
    { model: 'Isolation Forest', rate: IF.anomaly_rate_pct, color: COLORS.primary, count: IF.anomaly_sessions },
    { model: 'LSTM Autoencoder', rate: LSTM.anomaly_rate_pct, color: COLORS.accent, count: LSTM.anomaly_sessions },
    { model: 'GNN (GraphSAGE)', rate: GNN.anomaly_rate_pct, color: COLORS.warning, count: GNN.anomalous_users },
  ];

  // ---- Section 3: Risk distribution data ----
  const riskData = [
    { name: 'LOW',      value: fusion.risk_distribution.low,      color: COLORS.success },
    { name: 'MEDIUM',   value: fusion.risk_distribution.medium,   color: COLORS.warning },
    { name: 'HIGH',     value: fusion.risk_distribution.high,     color: COLORS.danger },
    { name: 'CRITICAL', value: fusion.risk_distribution.critical, color: '#dc2626' },
  ].filter(d => d.value > 0);

  // ---- Section 4: Model agreement data ----
  const agreementData = [
    { label: '0 Models', count: fusion.model_agreement.zero_models,  color: COLORS.dim,     description: 'No anomaly signal' },
    { label: '1 Model',  count: fusion.model_agreement.one_model,    color: COLORS.warning, description: 'Weak signal' },
    { label: '2 Models', count: fusion.model_agreement.two_models,   color: COLORS.danger,  description: 'Two models agree' },
    { label: '3 Models', count: fusion.model_agreement.three_models, color: '#dc2626',      description: 'All three agree' },
  ];

  // ---- Section 7: LSTM loss curves ----
  const lossEpochCount = Math.min(LSTM.train_losses.length, LSTM.val_losses.length);
  const lossData = LSTM.train_losses.slice(0, lossEpochCount).map((v, i) => ({
    epoch: `E${i + 1}`,
    train: parseFloat(v.toFixed(6)),
    val: parseFloat(LSTM.val_losses[i].toFixed(6)),
  }));

  return (
    <main id="model-analytics-page" aria-label="AI Model Analytics">

      {/* Page header */}
      <div className="page-header animate-in">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div>
            <h1 className="page-header-title">AI Model Analytics</h1>
            <p className="page-header-subtitle">
              Pre-computed results from the AI pipeline — Isolation Forest · LSTM Autoencoder · GNN · Fusion Engine
            </p>
          </div>
          <button
            id="analytics-refresh-btn"
            onClick={refetch}
            title="Refresh analytics data"
            style={{
              display: 'flex', alignItems: 'center', gap: 6,
              padding: '8px 14px', background: 'var(--bg-surface)',
              border: '1px solid var(--border)', borderRadius: 'var(--radius-md)',
              color: 'var(--text-muted)', cursor: 'pointer', fontSize: 12,
              transition: 'all 0.15s ease',
            }}
            onMouseEnter={e => { (e.currentTarget as HTMLElement).style.borderColor = 'var(--primary)'; (e.currentTarget as HTMLElement).style.color = 'var(--text)'; }}
            onMouseLeave={e => { (e.currentTarget as HTMLElement).style.borderColor = 'var(--border)'; (e.currentTarget as HTMLElement).style.color = 'var(--text-muted)'; }}
          >
            <span style={{ width: 14, height: 14 }}><RefreshIcon /></span>
            Refresh
          </button>
        </div>

        {/* Disclaimer */}
        <div className="disclaimer-badge animate-in animate-delay-1" style={{ marginTop: 14 }}>
          <span style={{ width: 14, height: 14 }}><AlertIcon /></span>
          <strong>Note:</strong>&nbsp; Anomaly rates are <em>not</em> classification accuracy. Label-based evaluation against the CERT answer files (precision–recall, time-ordered split) is reported separately in the evaluation results; it is not shown on this page.
        </div>
      </div>

      {/* ============================================================
          SECTION 1 — Model Summary Cards
          ============================================================ */}
      <section id="section-model-summary" aria-label="Model Summary" style={{ marginBottom: 24 }}>
        <div className="stat-cards-grid">

          <ModelSummaryCard
            id="card-isolation-forest"
            modelName="Isolation Forest"
            tag="Session-level"
            icon={<IFIcon />}
            accentColor={COLORS.primary}
            iconBg="rgba(124,58,237,0.15)"
            stats={[
              { label: 'Anomaly Rate',       value: fmtPct(IF.anomaly_rate_pct), highlight: true },
              { label: 'Sessions Analyzed',  value: fmt(IF.total_sessions) },
              { label: 'Anomalies Detected', value: fmt(IF.anomaly_sessions) },
              { label: 'Normal Sessions',    value: fmt(IF.normal_sessions) },
            ]}
            note={`${IF.n_estimators} trees · ${IF.n_features} features · trained in ${IF.training_duration_seconds}s`}
          />

          <ModelSummaryCard
            id="card-lstm"
            modelName="LSTM Autoencoder"
            tag="Sequence-level"
            icon={<LSTMIcon />}
            accentColor={COLORS.accent}
            iconBg="rgba(6,182,212,0.15)"
            stats={[
              { label: 'Anomaly Rate',       value: fmtPct(LSTM.anomaly_rate_pct), highlight: true },
              { label: 'Sessions Analyzed',  value: fmt(LSTM.total_sessions) },
              { label: 'Anomalies Detected', value: fmt(LSTM.anomaly_sessions) },
              { label: 'Best Val Loss',      value: fmtNum(LSTM.best_val_loss, 6) },
            ]}
            note={`Threshold: ${fmtNum(LSTM.threshold, 6)} (95th pct) · trained in ${Math.round(LSTM.training_duration_seconds)}s`}
          />

          <ModelSummaryCard
            id="card-gnn"
            modelName="GNN (GraphSAGE)"
            tag="User-level"
            icon={<GNNIcon />}
            accentColor={COLORS.warning}
            iconBg="rgba(245,158,11,0.15)"
            stats={[
              { label: 'Anomaly Rate',      value: fmtPct(GNN.anomaly_rate_pct), highlight: true },
              { label: 'Users Analyzed',    value: fmt(GNN.total_users) },
              { label: 'Anomalous Users',   value: fmt(GNN.anomalous_users) },
              { label: 'Graph Edges',       value: fmt(GNN.graph_edges) },
            ]}
            note={`${fmt(GNN.graph_nodes)} nodes · threshold ${fmtNum(GNN.threshold, 6)} · trained in ${GNN.training_duration_seconds}s`}
          />

          <ModelSummaryCard
            id="card-fusion"
            modelName="Fusion Engine"
            tag="Weighted"
            icon={<FusionIcon />}
            accentColor={COLORS.danger}
            iconBg="rgba(239,68,68,0.15)"
            stats={[
              { label: 'HIGH Risk Sessions',   value: fmt(fusion.risk_distribution.high), highlight: true },
              { label: 'MEDIUM Risk',          value: fmt(fusion.risk_distribution.medium) },
              { label: 'LOW Risk',             value: fmt(fusion.risk_distribution.low) },
              { label: 'CRITICAL Risk',        value: fmt(fusion.risk_distribution.critical) },
            ]}
            note={`IF:${fusion.weights.isolation_forest} · LSTM:${fusion.weights.lstm} · GNN:${fusion.weights.gnn} (model weights)`}
          />

        </div>
      </section>

      {/* ============================================================
          SECTION 2 & 3 — Anomaly Comparison + Risk Distribution
          ============================================================ */}
      <div className="charts-row chart-section" id="section-charts-row-1">

        {/* Section 2: Anomaly Detection by Model */}
        <div className="chart-wrapper" id="section-anomaly-comparison">
          <div className="chart-title">Anomaly Detection by Model</div>
          <div className="chart-subtitle">
            Percentage of sessions/users flagged as anomalous — <span style={{ color: COLORS.warning }}>not classification accuracy</span>
          </div>
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={anomalyCompData} margin={{ top: 4, right: 16, left: -8, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke={COLORS.border} vertical={false} />
              <XAxis
                dataKey="model"
                tick={{ fill: COLORS.muted, fontSize: 11 }}
                axisLine={false}
                tickLine={false}
              />
              <YAxis
                tick={{ fill: COLORS.muted, fontSize: 11 }}
                axisLine={false}
                tickLine={false}
                tickFormatter={(v) => `${v}%`}
                domain={[0, 'auto']}
              />
              <Tooltip content={<CustomTooltip />} cursor={{ fill: 'rgba(255,255,255,0.04)' }} />
              <Bar dataKey="rate" name="Anomaly Rate (%)" radius={[4, 4, 0, 0]}>
                {anomalyCompData.map((entry, i) => (
                  <Cell key={i} fill={entry.color} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>

          {/* Per-model count legend */}
          <div style={{ display: 'flex', justifyContent: 'space-around', marginTop: 8 }}>
            {anomalyCompData.map((d, i) => (
              <div key={i} style={{ textAlign: 'center' as const }}>
                <div style={{ fontSize: 18, fontWeight: 700, color: d.color }}>{fmtPct(d.rate)}</div>
                <div style={{ fontSize: 11, color: COLORS.muted }}>{fmt(d.count)} flagged</div>
              </div>
            ))}
          </div>
        </div>

        {/* Section 3: Final Risk Distribution */}
        <div className="chart-wrapper" id="section-risk-distribution">
          <div className="chart-title">Final Risk Level Distribution</div>
          <div className="chart-subtitle">Fusion engine classification across {fmt(fusion.total_sessions)} sessions</div>
          <ResponsiveContainer width="100%" height={260}>
            <PieChart>
              <Pie
                data={riskData}
                cx="50%"
                cy="50%"
                innerRadius={70}
                outerRadius={105}
                paddingAngle={3}
                dataKey="value"
                nameKey="name"
              >
                {riskData.map((entry, i) => (
                  <Cell key={i} fill={entry.color} />
                ))}
              </Pie>
              <Tooltip
                formatter={(v: any) => [v != null ? fmt(v) : '', 'Sessions']}
                contentStyle={{ background: 'var(--bg-elevated)', border: '1px solid var(--border)', borderRadius: 8, fontSize: 12 }}
                labelStyle={{ color: 'var(--text-muted)' }}
              />
              <Legend
                iconType="circle"
                iconSize={8}
                formatter={(value) => <span style={{ color: 'var(--text-muted)', fontSize: 12 }}>{value}</span>}
              />
            </PieChart>
          </ResponsiveContainer>

          {/* Risk distribution table */}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, marginTop: 8 }}>
            {[
              { level: 'LOW',    count: fusion.risk_distribution.low,      color: COLORS.success },
              { level: 'MEDIUM', count: fusion.risk_distribution.medium,   color: COLORS.warning },
              { level: 'HIGH',   count: fusion.risk_distribution.high,     color: COLORS.danger },
              { level: 'CRITICAL', count: fusion.risk_distribution.critical, color: '#dc2626' },
            ].map(({ level, count, color }) => (
              <div key={level} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '6px 10px', background: 'var(--bg-elevated)', borderRadius: 6, border: `1px solid ${color}30` }}>
                <span style={{ fontSize: 11, fontWeight: 700, color, textTransform: 'uppercase' as const }}>{level}</span>
                <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--text)' }}>{fmt(count)}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* ============================================================
          SECTION 4 — Model Agreement
          ============================================================ */}
      <section id="section-model-agreement" className="chart-section" aria-label="Model Agreement">
        <div className="chart-wrapper">
          <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', marginBottom: 4 }}>
            <div>
              <div className="chart-title">Model Agreement</div>
              <div className="chart-subtitle">
                Number of independent models that simultaneously flagged each session as anomalous
              </div>
            </div>
          </div>

          {/* Agreement description */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10, marginBottom: 20 }}>
            {agreementData.map((d) => (
              <div key={d.label} style={{
                padding: '12px 14px', background: 'var(--bg-elevated)',
                borderRadius: 8, borderLeft: `3px solid ${d.color}`,
              }}>
                <div style={{ fontSize: 20, fontWeight: 700, color: d.color }}>{fmt(d.count)}</div>
                <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--text)', margin: '2px 0' }}>{d.label}</div>
                <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>{d.description}</div>
              </div>
            ))}
          </div>

          <ResponsiveContainer width="100%" height={220}>
            <BarChart
              data={agreementData}
              margin={{ top: 4, right: 16, left: -8, bottom: 0 }}
            >
              <CartesianGrid strokeDasharray="3 3" stroke={COLORS.border} vertical={false} />
              <XAxis dataKey="label" tick={{ fill: COLORS.muted, fontSize: 11 }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fill: COLORS.muted, fontSize: 11 }} axisLine={false} tickLine={false} tickFormatter={(v) => v >= 1000 ? `${(v/1000).toFixed(0)}k` : v} />
              <Tooltip content={<CustomTooltip />} cursor={{ fill: 'rgba(255,255,255,0.04)' }} />
              <Bar dataKey="count" name="Sessions" radius={[4, 4, 0, 0]}>
                {agreementData.map((entry, i) => (
                  <Cell key={i} fill={entry.color} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>

          <div style={{ marginTop: 12, padding: '10px 14px', background: 'rgba(6,182,212,0.08)', borderRadius: 8, border: '1px solid rgba(6,182,212,0.2)', fontSize: 12, color: 'var(--text-muted)' }}>
            <strong style={{ color: 'var(--accent)' }}>Interpretation:</strong> Agreement between models is not evidence of malicious activity: in the label-based evaluation, the fused score ranks sessions worse than the Isolation Forest alone.
            {fmt(fusion.model_agreement.three_models)} sessions were flagged by all three models.
          </div>
        </div>
      </section>

      {/* ============================================================
          SECTION 5 — Evaluation Metrics (Tabbed)
          ============================================================ */}
      <section id="section-evaluation-metrics" className="chart-section" aria-label="Evaluation Metrics">
        <div className="chart-wrapper">
          <div className="chart-title" style={{ marginBottom: 16 }}>Model Evaluation Metrics</div>

          <div className="tabs" role="tablist">
            {[
              { id: 'isolation_forest', label: 'Isolation Forest' },
              { id: 'lstm',             label: 'LSTM' },
              { id: 'gnn',              label: 'GNN' },
              { id: 'fusion',           label: 'Fusion Engine' },
            ].map((tab) => (
              <button
                key={tab.id}
                id={`metrics-tab-${tab.id}`}
                role="tab"
                aria-selected={activeMetricsTab === tab.id}
                className={`tab${activeMetricsTab === tab.id ? ' active' : ''}`}
                onClick={() => setActiveMetricsTab(tab.id as typeof activeMetricsTab)}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {/* Isolation Forest metrics */}
          {activeMetricsTab === 'isolation_forest' && (
            <div id="metrics-panel-isolation-forest" role="tabpanel" className="metrics-grid animate-in">
              <MetricItem label="Anomaly Rate" value={fmtPct(IF.anomaly_rate_pct)} note="(Not accuracy)" />
              <MetricItem label="Total Sessions" value={fmt(IF.total_sessions)} />
              <MetricItem label="Anomalies" value={fmt(IF.anomaly_sessions)} />
              <MetricItem label="Normal Sessions" value={fmt(IF.normal_sessions)} />
              <MetricItem label="Training Duration" value={`${IF.training_duration_seconds}s`} />
              <MetricItem label="N Estimators" value={IF.n_estimators} />
              <MetricItem label="Contamination" value={IF.contamination} />
              <MetricItem label="N Features" value={IF.n_features} />
              <MetricItem label="Score Mean" value={fmtNum(IF.score_stats.mean)} />
              <MetricItem label="Score Std" value={fmtNum(IF.score_stats.std)} />
              <MetricItem label="Score Max" value={fmtNum(IF.score_stats.score_max)} />
              <MetricItem label="Score P95" value={fmtNum(IF.score_stats.p95)} />
              <MetricItem label="Score P99" value={IF.score_stats.p99 != null ? fmtNum(IF.score_stats.p99) : 'N/A'} />
              <MetricItem label="Accuracy" value={null} />
              <MetricItem label="Precision / Recall / F1" value={null} />
            </div>
          )}

          {/* LSTM metrics */}
          {activeMetricsTab === 'lstm' && (
            <div id="metrics-panel-lstm" role="tabpanel" className="metrics-grid animate-in">
              <MetricItem label="Anomaly Rate" value={fmtPct(LSTM.anomaly_rate_pct)} note="(Not accuracy)" />
              <MetricItem label="Total Sessions" value={fmt(LSTM.total_sessions)} />
              <MetricItem label="Anomalies" value={fmt(LSTM.anomaly_sessions)} />
              <MetricItem label="Best Val Loss" value={fmtNum(LSTM.best_val_loss, 6)} />
              <MetricItem label="Final Train Loss" value={fmtNum(LSTM.final_train_loss, 6)} />
              <MetricItem label="Threshold (95th pct)" value={fmtNum(LSTM.threshold, 6)} />
              <MetricItem label="Recon Error Mean" value={fmtNum(LSTM.reconstruction_error_mean, 6)} />
              <MetricItem label="Recon Error Std" value={fmtNum(LSTM.reconstruction_error_std, 6)} />
              <MetricItem label="Training Duration" value={`${LSTM.training_duration_seconds}s`} />
              <MetricItem label="Accuracy" value={null} />
              <MetricItem label="Precision / Recall / F1" value={null} />
            </div>
          )}

          {/* GNN metrics */}
          {activeMetricsTab === 'gnn' && (
            <div id="metrics-panel-gnn" role="tabpanel" className="metrics-grid animate-in">
              <MetricItem label="Anomaly Rate" value={fmtPct(GNN.anomaly_rate_pct)} note="(Not accuracy)" />
              <MetricItem label="Total Users" value={fmt(GNN.total_users)} />
              <MetricItem label="Anomalous Users" value={fmt(GNN.anomalous_users)} />
              <MetricItem label="Normal Users" value={fmt(GNN.normal_users)} />
              <MetricItem label="Graph Nodes" value={fmt(GNN.graph_nodes)} />
              <MetricItem label="Graph Edges" value={fmt(GNN.graph_edges)} />
              <MetricItem label="Threshold (95th pct)" value={fmtNum(GNN.threshold, 6)} />
              <MetricItem label="Score Mean" value={fmtNum(GNN.score_stats.mean, 6)} />
              <MetricItem label="Score Std" value={fmtNum(GNN.score_stats.std, 6)} />
              <MetricItem label="Score Max" value={fmtNum(GNN.score_stats.score_max, 6)} />
              <MetricItem label="Training Duration" value={`${GNN.training_duration_seconds}s`} />
              <MetricItem label="Accuracy" value={null} />
              <MetricItem label="Precision / Recall / F1" value={null} />
            </div>
          )}

          {/* Fusion metrics */}
          {activeMetricsTab === 'fusion' && (
            <div id="metrics-panel-fusion" role="tabpanel" className="metrics-grid animate-in">
              <MetricItem label="Total Sessions" value={fmt(fusion.total_sessions)} />
              <MetricItem label="HIGH Risk" value={fmt(fusion.risk_distribution.high)} />
              <MetricItem label="MEDIUM Risk" value={fmt(fusion.risk_distribution.medium)} />
              <MetricItem label="LOW Risk" value={fmt(fusion.risk_distribution.low)} />
              <MetricItem label="CRITICAL Risk" value={fmt(fusion.risk_distribution.critical)} />
              <MetricItem label="IF Weight" value={fusion.weights.isolation_forest} />
              <MetricItem label="LSTM Weight" value={fusion.weights.lstm} />
              <MetricItem label="GNN Weight" value={fusion.weights.gnn} />
              <MetricItem label="3-Model Agreement" value={fmt(fusion.model_agreement.three_models)} />
              <MetricItem label="0-Model (No Flag)" value={fmt(fusion.model_agreement.zero_models)} />
              <MetricItem label="Accuracy" value={null} />
            </div>
          )}
        </div>
      </section>

      {/* ============================================================
          SECTION 6 — Top Suspicious Users
          ============================================================ */}
      <section id="section-top-users" className="chart-section" aria-label="Top Suspicious Users">
        <div className="chart-wrapper">
          <div className="chart-title" style={{ marginBottom: 4 }}>Highest-Scored Users (anomaly ranking, not confirmed insiders)</div>
          <div className="chart-subtitle" style={{ marginBottom: 20 }}>
            Ranked by mean fusion risk score — sourced from the Fusion Engine output
          </div>

          <div style={{ overflowX: 'auto' as const }}>
            <table className="data-table" id="top-users-table" aria-label="Highest-scored users by fused anomaly score">
              <thead>
                <tr>
                  <th>Rank</th>
                  <th>User ID</th>
                  <th>Mean Risk Score</th>
                  <th>Max Risk Score</th>
                  <th>Total Sessions</th>
                  <th>Risk Level</th>
                </tr>
              </thead>
              <tbody>
                {fusion.top_suspicious_users.map((user: TopSuspiciousUser) => (
                  <tr key={user.user} id={`user-row-${user.user}`}>
                    <td><RankBadge rank={user.rank} /></td>
                    <td>
                      <span style={{ fontFamily: 'monospace', fontWeight: 600, color: 'var(--accent)' }}>
                        {user.user}
                      </span>
                    </td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                        <div className="progress-bar-track" style={{ width: 80 }}>
                          <div
                            className="progress-bar-fill"
                            style={{
                              width: `${(user.mean_risk_score * 100).toFixed(1)}%`,
                              background: RISK_COLORS[user.risk_level] ?? COLORS.muted,
                            }}
                          />
                        </div>
                        <span style={{ fontWeight: 600, fontSize: 13 }}>
                          {user.mean_risk_score.toFixed(4)}
                        </span>
                      </div>
                    </td>
                    <td style={{ fontWeight: 600, color: RISK_COLORS[user.risk_level] }}>
                      {user.max_risk_score.toFixed(4)}
                    </td>
                    <td>{fmt(user.total_sessions)}</td>
                    <td><RiskBadge level={user.risk_level} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* ============================================================
          SECTION 7 — Score Distributions / Training Curves
          ============================================================ */}
      <div className="charts-row chart-section" id="section-score-distributions">

        {/* LSTM Loss Curves */}
        <div className="chart-wrapper" id="section-lstm-loss-curve">
          <div className="chart-title">LSTM Training Curves</div>
          <div className="chart-subtitle">
            Training and validation loss per epoch — best val loss: {fmtNum(LSTM.best_val_loss, 6)}
          </div>
          <ResponsiveContainer width="100%" height={240}>
            <LineChart data={lossData} margin={{ top: 4, right: 16, left: -8, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke={COLORS.border} />
              <XAxis dataKey="epoch" tick={{ fill: COLORS.muted, fontSize: 11 }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fill: COLORS.muted, fontSize: 11 }} axisLine={false} tickLine={false} tickFormatter={(v) => v.toFixed(2)} />
              <Tooltip
                contentStyle={{ background: 'var(--bg-elevated)', border: '1px solid var(--border)', borderRadius: 8, fontSize: 12 }}
                labelStyle={{ color: 'var(--text-muted)' }}
              />
              <Legend formatter={(v) => <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>{v}</span>} />
              <Line type="monotone" dataKey="train" name="Train Loss" stroke={COLORS.primary} strokeWidth={2} dot={false} />
              <Line type="monotone" dataKey="val"   name="Val Loss"   stroke={COLORS.accent}  strokeWidth={2} dot={false} />
              <ReferenceLine y={LSTM.best_val_loss} stroke={COLORS.success} strokeDasharray="4 4" label={{ value: 'Best', fill: COLORS.success, fontSize: 10 }} />
            </LineChart>
          </ResponsiveContainer>
        </div>

        {/* Score stats comparison */}
        <div className="chart-wrapper" id="section-score-stats">
          <div className="chart-title">Score Distribution Summary</div>
          <div className="chart-subtitle">
            Statistical summary of anomaly scores — higher = more anomalous
          </div>
          <ResponsiveContainer width="100%" height={240}>
            <BarChart
              data={[
                { stat: 'Mean',   IF: IF.score_stats.mean, LSTM: LSTM.score_stats.mean, GNN: GNN.score_stats.mean },
                { stat: 'Std',    IF: IF.score_stats.std,  LSTM: LSTM.score_stats.std,  GNN: GNN.score_stats.std  },
                { stat: 'P95',    IF: IF.score_stats.p95,  LSTM: LSTM.score_stats.p95,  GNN: GNN.score_stats.p95  },
              ]}
              margin={{ top: 4, right: 16, left: -8, bottom: 0 }}
            >
              <CartesianGrid strokeDasharray="3 3" stroke={COLORS.border} vertical={false} />
              <XAxis dataKey="stat" tick={{ fill: COLORS.muted, fontSize: 11 }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fill: COLORS.muted, fontSize: 11 }} axisLine={false} tickLine={false} tickFormatter={(v) => v.toFixed(3)} />
              <Tooltip
                contentStyle={{ background: 'var(--bg-elevated)', border: '1px solid var(--border)', borderRadius: 8, fontSize: 12 }}
                labelStyle={{ color: 'var(--text-muted)' }}
                formatter={(v: any) => v != null ? v.toFixed(6) : ''}
              />
              <Legend formatter={(v) => <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>{v}</span>} />
              <Bar dataKey="IF"   name="Isolation Forest" fill={COLORS.primary} radius={[4,4,0,0]} />
              <Bar dataKey="LSTM" name="LSTM Autoencoder" fill={COLORS.accent}  radius={[4,4,0,0]} />
              <Bar dataKey="GNN"  name="GNN"              fill={COLORS.warning} radius={[4,4,0,0]} />
            </BarChart>
          </ResponsiveContainer>
          <div style={{ marginTop: 10, fontSize: 11, color: 'var(--text-dim)' }}>
            * Scores are model-specific and not directly comparable in absolute terms. Each model uses its own threshold.
          </div>
        </div>
      </div>

    </main>
  );
};

// ---- Small helper sub-component for a single metric row ----
const MetricItem: React.FC<{ label: string; value: string | number | null; note?: string }> = ({ label, value, note }) => (
  <div className="metric-item">
    <div className="metric-item-label">{label}{note && <span style={{ color: 'var(--warning)', marginLeft: 4 }}>{note}</span>}</div>
    {value === null ? (
      <div className="metric-item-value na">Not shown here: see the label-based evaluation</div>
    ) : (
      <div className="metric-item-value">{value}</div>
    )}
  </div>
);

export default ModelAnalytics;
