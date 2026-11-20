// ============================================================
// Shared TypeScript types for the Insider Threat Dashboard
// ============================================================

// --- Auth ---
export interface LoginRequest {
  email: string;
  password: string;
}

export interface AuthTokens {
  access_token: string;
  refresh_token: string;
  token_type: string;
}

// --- Score Stats ---
export interface ScoreStats {
  mean: number;
  std: number;
  score_min: number;
  score_max: number;
  p95: number;
  p99: number | null;
}

// --- Isolation Forest ---
export interface IsolationForestAnalytics {
  total_sessions: number;
  normal_sessions: number;
  anomaly_sessions: number;
  /** Anomaly rate as % — NOT classification accuracy */
  anomaly_rate_pct: number;
  training_duration_seconds: number;
  n_estimators: number;
  contamination: number;
  n_features: number;
  score_stats: ScoreStats;
  /** Always null — no ground-truth labels available */
  accuracy: null;
}

// --- LSTM Autoencoder ---
export interface LSTMAnalytics {
  total_sessions: number;
  normal_sessions: number;
  anomaly_sessions: number;
  /** Anomaly rate as % — NOT classification accuracy */
  anomaly_rate_pct: number;
  training_duration_seconds: number;
  best_val_loss: number;
  final_train_loss: number;
  reconstruction_error_mean: number;
  reconstruction_error_std: number;
  threshold: number;
  train_losses: number[];
  val_losses: number[];
  score_stats: ScoreStats;
  /** Always null — no ground-truth labels available */
  accuracy: null;
}

// --- GNN ---
export interface GNNAnalytics {
  total_users: number;
  normal_users: number;
  anomalous_users: number;
  /** Anomaly rate as % — NOT classification accuracy */
  anomaly_rate_pct: number;
  graph_nodes: number;
  graph_edges: number;
  training_duration_seconds: number;
  threshold: number;
  score_stats: ScoreStats;
  /** Always null — no ground-truth labels available */
  accuracy: null;
}

// --- Fusion Engine ---
export interface RiskDistribution {
  low: number;
  medium: number;
  high: number;
  critical: number;
}

export interface ModelAgreement {
  zero_models: number;
  one_model: number;
  two_models: number;
  three_models: number;
}

export interface TopSuspiciousUser {
  rank: number;
  user: string;
  mean_risk_score: number;
  max_risk_score: number;
  total_sessions: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
}

export interface FusionAnalytics {
  total_sessions: number;
  weights: Record<string, number>;
  risk_distribution: RiskDistribution;
  model_agreement: ModelAgreement;
  top_suspicious_users: TopSuspiciousUser[];
}

// --- Root Analytics Response ---
export interface ModelAnalyticsResponse {
  isolation_forest: IsolationForestAnalytics;
  lstm: LSTMAnalytics;
  gnn: GNNAnalytics;
  fusion: FusionAnalytics;
}

// --- Threats ---
export interface ThreatSession {
  session_id: string;
  user: string;
  pc: string;
  final_risk_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  flag_count: number;
  if_flag: boolean;
  lstm_flag: boolean;
  gnn_flag: boolean;
}

export interface PaginatedThreatsResponse {
  items: ThreatSession[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface ThreatQuery {
  page?: number;
  page_size?: number;
  risk_level?: string;
  user?: string;
  pc?: string;
  min_risk_score?: number;
  sort_by?: string;
  sort_desc?: boolean;
}

export interface AlertSession extends ThreatSession {
  alert_id: string;
  timestamp: string | null;
}

export interface PaginatedAlertsResponse {
  items: AlertSession[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface AlertQuery {
  page?: number;
  page_size?: number;
  risk_level?: string;
  min_risk_score?: number;
  user?: string;
  pc?: string;
  flag_count?: number;
}

export interface AlertContext {
  session_id: string;
  user: string;
  pc: string;
  model_scores: {
    final_risk_score: number;
    if_score: number;
    lstm_score: number;
    gnn_score: number;
    flag_count: number;
  };
  shap_evidence: {
    top_features: Array<{
      feature: string;
      feature_value: number;
      contribution: number;
      direction: string;
    }>;
  };
  graph_evidence: {
    relationships: {
      user_historical_pcs: number | null;
      pc_historical_users: number | null;
    } | null;
  };
  behavioral_evidence: {
    session_event_count: number | null;
  };
}

export interface AlertExplanation {
  session_id: string;
  risk_level: string;
  final_risk_score: number;
  model_agreement: number;
  top_shap_features: string[];
  graph_context: Record<string, unknown> | null;
  grounded_explanation: string;
}
