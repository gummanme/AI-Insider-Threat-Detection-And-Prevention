import React, { lazy, Suspense, useEffect, useState } from 'react';
import Sidebar from './components/common/Sidebar';
import Navbar from './components/common/Navbar';
import SocConsole from './pages/SocConsole';
import Login from './pages/Login';
import { AuthProvider } from './context/AuthContext';
import { useAuth } from './context/useAuth';
import { alertsService, threatsService } from './services/api';
import type { AlertSession, ThreatSession } from './types';

const ModelAnalytics = lazy(() => import('./pages/ModelAnalytics'));

type PageId = 'dashboard' | 'analytics' | 'threats' | 'alerts' | 'graphrag' | 'soc';

const PAGE_META: Record<PageId, { title: string; subtitle: string }> = {
  dashboard: { title: 'Dashboard', subtitle: 'Current risk overview from analyzed sessions' },
  analytics: { title: 'AI Model Analytics', subtitle: 'Model performance and fused risk distribution' },
  threats: { title: 'Threats', subtitle: 'Sessions ranked by fused risk score' },
  alerts: { title: 'Alerts', subtitle: 'Review high-risk sessions and their evidence' },
  graphrag: { title: 'GraphRAG Investigation', subtitle: 'Grounded explanations and relationship evidence' },
  soc: { title: 'SOC Console', subtitle: 'Alerts, prevention, login approval and identity & access (IAM)' },
};

function errorMessage(error: unknown): string {
  const responseDetail = (error as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
  return responseDetail ?? (error as Error)?.message ?? 'The request could not be completed.';
}

function useRemoteData<T>(loader: () => Promise<T>) {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [reload, setReload] = useState(0);
  useEffect(() => {
    let active = true;
    setLoading(true);
    setError('');
    loader().then(result => { if (active) setData(result); })
      .catch(reason => { if (active) setError(errorMessage(reason)); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [loader, reload]);
  return { data, loading, error, refresh: () => setReload(value => value + 1) };
}

function DataState({ loading, error, empty, onRetry, children }: {
  loading: boolean; error: string; empty: boolean; onRetry: () => void; children: React.ReactNode;
}) {
  if (loading) return <div className="state-message" role="status">Loading data…</div>;
  if (error) return <div className="state-message state-error" role="alert"><p>{error}</p><button className="secondary-button" onClick={onRetry}>Retry</button></div>;
  if (empty) return <div className="state-message">No matching records are available from the backend.</div>;
  return <>{children}</>;
}

function formatScore(score: number) { return `${(score * 100).toFixed(1)}%`; }

function RiskTag({ level }: { level: string }) {
  return <span className={`risk-tag risk-${level.toLowerCase()}`}>{level}</span>;
}

function SessionTable({ items, onSelect }: { items: Array<ThreatSession | AlertSession>; onSelect?: (item: ThreatSession | AlertSession) => void }) {
  return (
    <div className="table-scroll"><table className="data-table">
      <thead><tr><th>Risk</th><th>Score</th><th>User</th><th>Device</th><th>Model agreement</th><th>Session</th></tr></thead>
      <tbody>{items.map(item => <tr key={item.session_id} onClick={() => onSelect?.(item)} className={onSelect ? 'clickable-row' : undefined}>
        <td><RiskTag level={item.risk_level} /></td><td>{formatScore(item.final_risk_score)}</td><td>{item.user}</td><td>{item.pc}</td>
        <td>{item.flag_count} / 3</td><td className="session-id">{item.session_id}</td>
      </tr>)}</tbody>
    </table></div>
  );
}

function ThreatsPage({ onInvestigate }: { onInvestigate: (sessionId: string) => void }) {
  const [risk, setRisk] = useState('');
  const [query, setQuery] = useState('');
  const [appliedQuery, setAppliedQuery] = useState('');
  const loader = React.useCallback(() => threatsService.getThreats({
    page: 1, page_size: 100, risk_level: risk || undefined, user: appliedQuery || undefined,
  }), [risk, appliedQuery]);
  const { data, loading, error, refresh } = useRemoteData(loader);
  return <section className="content-section">
    <div className="section-toolbar">
      <div><h1>Threat sessions</h1><p>{data ? `${data.total.toLocaleString()} matching sessions` : 'Filtered, live threat records'}</p></div>
      <div className="filter-controls">
        <input aria-label="Filter by exact user ID" placeholder="Exact user ID" value={query} onChange={event => setQuery(event.target.value)} onKeyDown={event => { if (event.key === 'Enter') setAppliedQuery(query.trim()); }} />
        <select aria-label="Filter by risk" value={risk} onChange={event => setRisk(event.target.value)}><option value="">All risk levels</option><option>LOW</option><option>MEDIUM</option><option>HIGH</option><option>CRITICAL</option></select>
        <button className="secondary-button" onClick={() => setAppliedQuery(query.trim())}>Apply</button>
      </div>
    </div>
    <DataState loading={loading} error={error} empty={!data?.items.length} onRetry={refresh}>
      {data && <><SessionTable items={data.items} onSelect={item => onInvestigate(item.session_id)} /><div className="table-footnote">Showing page {data.page} of {Math.max(data.total_pages, 1)} · {data.page_size} records per page</div></>}
    </DataState>
  </section>;
}

function AlertsPage({ onInvestigate }: { onInvestigate: (sessionId: string) => void }) {
  const [risk, setRisk] = useState('');
  const loader = React.useCallback(() => alertsService.getAlerts({ page: 1, page_size: 100, risk_level: risk || undefined }), [risk]);
  const { data, loading, error, refresh } = useRemoteData(loader);
  return <section className="content-section">
    <div className="section-toolbar"><div><h1>Scored sessions</h1><p>{data ? `${data.total.toLocaleString()} model-scored sessions, ordered by fused score (not confirmed alerts; SOC alerts are in the SOC Console)` : 'Model-scored sessions'}</p></div>
      <select aria-label="Filter alerts by risk" value={risk} onChange={event => setRisk(event.target.value)}><option value="">All risk levels</option><option>LOW</option><option>MEDIUM</option><option>HIGH</option><option>CRITICAL</option></select>
    </div>
    <DataState loading={loading} error={error} empty={!data?.items.length} onRetry={refresh}>
      {data && <SessionTable items={data.items} onSelect={item => onInvestigate(item.session_id)} />}
    </DataState>
  </section>;
}

function GraphRAGPage({ initialSessionId }: { initialSessionId: string }) {
  const [sessionId, setSessionId] = useState(initialSessionId);
  const [selectedId, setSelectedId] = useState(initialSessionId);
  const loader = React.useCallback(async () => {
    if (!selectedId) throw new Error('Select an alert session to load its investigation evidence.');
    const [context, explanation] = await Promise.all([
      alertsService.getContext(selectedId), alertsService.getExplanation(selectedId),
    ]);
    return { context, explanation };
  }, [selectedId]);
  const { data, loading, error, refresh } = useRemoteData(loader);
  return <section className="content-section">
    <div className="section-toolbar"><div><h1>Session investigation</h1><p>SHAP features, model scores, behavioral counts, and graph relationships from alert evidence.</p></div>
      <form className="filter-controls" onSubmit={event => { event.preventDefault(); setSelectedId(sessionId.trim()); }}>
        <input aria-label="Session ID" placeholder="Enter a session ID" value={sessionId} onChange={event => setSessionId(event.target.value)} required />
        <button className="secondary-button" type="submit">Investigate</button>
      </form>
    </div>
    {!selectedId ? <div className="state-message">Open an alert or enter a session ID to see available evidence.</div> :
      <DataState loading={loading} error={error} empty={false} onRetry={refresh}>
        {data && <div className="investigation-grid">
          <article className="data-panel"><h2>Grounded explanation</h2><p>{data.explanation.grounded_explanation}</p><div className="evidence-meta">Risk <RiskTag level={data.explanation.risk_level} /> · Score {formatScore(data.explanation.final_risk_score)} · {data.explanation.model_agreement} models flagged</div></article>
          <article className="data-panel"><h2>Model scores</h2><dl className="metric-list">{Object.entries(data.context.model_scores).map(([key, value]) => <div key={key}><dt>{key.replace(/_/g, ' ')}</dt><dd>{key.includes('score') ? formatScore(value) : value}</dd></div>)}</dl></article>
          <article className="data-panel"><h2>SHAP features</h2>{data.context.shap_evidence.top_features.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>Feature</th><th>Value</th><th>Contribution</th><th>Direction</th></tr></thead><tbody>{[...data.context.shap_evidence.top_features].sort((x, y) => Math.abs(y.contribution) - Math.abs(x.contribution)).map((feature, index) => <tr key={`${feature.feature}-${index}`}><td>{feature.feature}</td><td>{Number(feature.feature_value).toLocaleString(undefined, { maximumFractionDigits: 3 })}</td><td>{Number(feature.contribution).toFixed(3)}</td><td><span className={`risk-tag risk-${feature.direction === 'anomalous' ? 'high' : 'low'}`}>{feature.direction}</span></td></tr>)}</tbody></table></div> : <p className="muted-copy">No SHAP features were returned for this session.</p>}</article>
          <article className="data-panel"><h2>Graph and behavior</h2><dl className="metric-list"><div><dt>User historical devices</dt><dd>{data.context.graph_evidence.relationships?.user_historical_pcs ?? 'Not available'}</dd></div><div><dt>Device historical users</dt><dd>{data.context.graph_evidence.relationships?.pc_historical_users ?? 'Not available'}</dd></div><div><dt>Events in session</dt><dd>{data.context.behavioral_evidence.session_event_count ?? 'Not available'}</dd></div><div><dt>Top SHAP features</dt><dd>{data.explanation.top_shap_features.join(', ') || 'Not available'}</dd></div></dl></article>
        </div>}
      </DataState>}
  </section>;
}

function DashboardPage({ navigate, onInvestigate }: { navigate: (page: PageId) => void; onInvestigate: (sessionId: string) => void }) {
  const loader = React.useCallback(async () => {
    const [threats, high, medium] = await Promise.all([
      threatsService.getThreats({ page: 1, page_size: 8 }),
      threatsService.getThreats({ page: 1, page_size: 1, risk_level: 'HIGH' }),
      threatsService.getThreats({ page: 1, page_size: 1, risk_level: 'MEDIUM' }),
    ]);
    return { threats, high: high.total, medium: medium.total };
  }, []);
  const { data, loading, error, refresh } = useRemoteData(loader);
  return <section className="content-section">
    <div className="section-toolbar"><div><h1>Threat activity</h1><p>Live summary of the latest risk-scored sessions and alerts</p></div><button className="secondary-button" onClick={refresh}>Refresh</button></div>
    <DataState loading={loading} error={error} empty={!data || !data.threats.total} onRetry={refresh}>
      {data && <><div className="overview-stats"><button className="overview-stat" onClick={() => navigate('threats')}><span>Sessions scored</span><strong>{data.threats.total.toLocaleString()}</strong><small>CERT r4.2 sessions scored by IF · LSTM · GNN · CNN fusion</small></button><button className="overview-stat" onClick={() => navigate('threats')}><span>High-risk sessions</span><strong>{data.high.toLocaleString()}</strong><small>{(data.high / Math.max(data.threats.total, 1) * 100).toFixed(2)}% of sessions · fusion score ≥ 0.50</small></button><button className="overview-stat" onClick={() => navigate('threats')}><span>Medium-risk sessions</span><strong>{data.medium.toLocaleString()}</strong><small>Fusion score 0.25–0.50 · live SOC alerts are in the SOC Console</small></button></div>
        <div className="data-panel"><div className="panel-heading"><div><h2>Highest-risk sessions</h2><p>Click a session to open its investigation (SHAP, model scores, graph evidence)</p></div><button className="text-button" onClick={() => navigate('threats')}>View all</button></div><SessionTable items={data.threats.items} onSelect={item => onInvestigate(item.session_id)} /></div></>}
    </DataState>
  </section>;
}

function AppShell() {
  const { user, isLoading, logout } = useAuth();
  const [activePage, setActivePage] = useState<PageId>('dashboard');
  const [investigationSession, setInvestigationSession] = useState('');
  const meta = PAGE_META[activePage];

  // While validating the existing session, show a spinner
  if (isLoading) {
    return (
      <div className="loading-container">
        <div className="spinner" aria-label="Checking session" />
        <span className="loading-text">Checking your session…</span>
      </div>
    );
  }

  // Not authenticated — show the login page
  if (!user) return <Login />;

  const navigateToInvestigation = (sessionId: string) => {
    setInvestigationSession(sessionId);
    setActivePage('graphrag');
  };

  const renderPage = () => {
    switch (activePage) {
      case 'dashboard': return <DashboardPage navigate={setActivePage} onInvestigate={navigateToInvestigation} />;
      case 'analytics': return <Suspense fallback={<div className="state-message" role="status">Loading analytics…</div>}><ModelAnalytics /></Suspense>;
      case 'threats': return <ThreatsPage onInvestigate={navigateToInvestigation} />;
      case 'alerts': return <AlertsPage onInvestigate={navigateToInvestigation} />;
      case 'graphrag': return <GraphRAGPage initialSessionId={investigationSession} />;
      case 'soc': return <SocConsole />;
    }
  };

  return (
    <div className="app-shell">
      <Sidebar activePage={activePage} onNavigate={page => setActivePage(page as PageId)} />
      <div className="main-area">
        <Navbar title={meta.title} subtitle={meta.subtitle} onSignOut={logout} />
        <div className="page-content">{renderPage()}</div>
      </div>
    </div>
  );
}

function App() {
  return (
    <AuthProvider>
      <AppShell />
    </AuthProvider>
  );
}

export default App;
