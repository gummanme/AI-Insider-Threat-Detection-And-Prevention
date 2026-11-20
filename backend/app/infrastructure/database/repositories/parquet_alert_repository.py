import os
import pandas as pd
from typing import Optional, Tuple, List, Dict, Any
import structlog

from backend.app.application.interfaces.alert_repository import IAlertRepository
from backend.app.domain.models.alert import (
    AlertBaseResponse,
    AlertContextResponse,
    AlertExplanationResponse,
    ModelScores,
    ShapEvidence,
    ShapFeature,
    GraphEvidence,
    GraphRelationships,
    BehavioralEvidence
)

logger = structlog.get_logger("app.infrastructure.parquet_alert_repo")

class ParquetAlertRepository(IAlertRepository):
    _instance = None
    _df_risk: Optional[pd.DataFrame] = None
    _df_shap: Optional[pd.DataFrame] = None
    _df_graph: Optional[pd.DataFrame] = None

    def __new__(cls, risk_path: str, shap_path: str, graph_path: str):
        if cls._instance is None:
            cls._instance = super(ParquetAlertRepository, cls).__new__(cls)
            cls._instance._load_data(risk_path, shap_path, graph_path)
        return cls._instance

    def _load_data(self, risk_path: str, shap_path: str, graph_path: str):
        try:
            logger.info("Loading Parquet alert datasets into memory")
            self._df_risk = pd.read_parquet(risk_path)
            
            # Normalize risk_level if needed
            if 'risk_category' in self._df_risk.columns and 'risk_level' not in self._df_risk.columns:
                self._df_risk['risk_level'] = self._df_risk['risk_category']
                
            # Keep only high and critical for base alerts by default if needed, 
            # but we can just let filters handle it. For safety, we keep all.
            
            try:
                self._df_shap = pd.read_parquet(shap_path)
            except Exception as e:
                logger.warning("Failed to load SHAP parquet, continuing without it.", error=str(e))
                self._df_shap = pd.DataFrame()
                
            try:
                self._df_graph = pd.read_parquet(graph_path)
            except Exception as e:
                logger.warning("Failed to load GraphRAG parquet, continuing without it.", error=str(e))
                self._df_graph = pd.DataFrame()
                
            logger.info("Alert datasets loaded successfully")
        except Exception as e:
            logger.error("Failed to load primary Parquet risk dataset", error=str(e))
            self._df_risk = pd.DataFrame()

    def _row_to_base_model(self, row: pd.Series) -> AlertBaseResponse:
        return AlertBaseResponse(
            alert_id=str(row['session_id']),
            session_id=str(row['session_id']),
            user=str(row.get('user', 'Unknown')),
            pc=str(row.get('pc', 'Unknown')),
            final_risk_score=float(row.get('final_risk_score', 0.0)),
            risk_level=str(row.get('risk_level', 'UNKNOWN')),
            flag_count=int(row.get('flag_count', 0)),
            if_flag=bool(row.get('if_flag', False)),
            lstm_flag=bool(row.get('lstm_flag', False)),
            gnn_flag=bool(row.get('gnn_flag', False)),
            timestamp=None
        )

    async def get_alerts(
        self,
        page: int = 1,
        page_size: int = 50,
        risk_level: Optional[str] = None,
        min_risk_score: Optional[float] = None,
        user: Optional[str] = None,
        pc: Optional[str] = None,
        flag_count: Optional[int] = None
    ) -> Tuple[List[AlertBaseResponse], int]:
        
        if self._df_risk is None or self._df_risk.empty:
            return [], 0

        df_filtered = self._df_risk

        if risk_level:
            df_filtered = df_filtered[df_filtered['risk_level'].str.upper() == risk_level.upper()]
        if user:
            df_filtered = df_filtered[df_filtered['user'] == user]
        if pc:
            df_filtered = df_filtered[df_filtered['pc'] == pc]
        if flag_count is not None:
            df_filtered = df_filtered[df_filtered['flag_count'] == flag_count]
        if min_risk_score is not None:
            df_filtered = df_filtered[df_filtered['final_risk_score'] >= min_risk_score]

        # Always sort by highest risk first for alerts
        df_filtered = df_filtered.sort_values(by='final_risk_score', ascending=False)

        total = len(df_filtered)
        
        start_idx = (page - 1) * page_size
        end_idx = start_idx + page_size
        df_paged = df_filtered.iloc[start_idx:end_idx]

        items = [self._row_to_base_model(row) for _, row in df_paged.iterrows()]
        
        return items, total

    async def get_alert_context(self, session_id: str) -> Optional[AlertContextResponse]:
        if self._df_risk is None or self._df_risk.empty:
            return None
            
        risk_matches = self._df_risk[self._df_risk['session_id'] == session_id]
        if risk_matches.empty:
            return None
            
        risk_row = risk_matches.iloc[0]
        
        # 1. Model Scores
        model_scores = ModelScores(
            final_risk_score=float(risk_row.get('final_risk_score', 0.0)),
            if_score=float(risk_row.get('if_score_norm', 0.0)),
            lstm_score=float(risk_row.get('lstm_score_norm', 0.0)),
            gnn_score=float(risk_row.get('gnn_score_norm', 0.0)),
            flag_count=int(risk_row.get('flag_count', 0))
        )
        
        # 2. SHAP Evidence
        shap_feats = []
        if self._df_shap is not None and not self._df_shap.empty:
            shap_matches = self._df_shap[self._df_shap['session_id'] == session_id]
            for _, s_row in shap_matches.iterrows():
                shap_feats.append(ShapFeature(
                    feature=str(s_row['feature']),
                    feature_value=float(s_row['feature_value']),
                    contribution=float(s_row['shap_value']),
                    direction=str(s_row['contribution_direction'])
                ))
        shap_evidence = ShapEvidence(top_features=shap_feats)
        
        # 3. Graph Evidence & Behavioral Evidence
        graph_rels = None
        event_count = None
        if self._df_graph is not None and not self._df_graph.empty:
            graph_matches = self._df_graph[self._df_graph['session_id'] == session_id]
            if not graph_matches.empty:
                g_row = graph_matches.iloc[0]
                
                # Check for dictionary structure from graphrag evidence json_normalize
                if 'graph_relationships.user_historical_pcs' in g_row:
                    graph_rels = GraphRelationships(
                        user_historical_pcs=int(g_row.get('graph_relationships.user_historical_pcs', 0)),
                        pc_historical_users=int(g_row.get('graph_relationships.pc_historical_users', 0))
                    )
                if 'timeline_events.session_event_count' in g_row:
                    event_count = int(g_row.get('timeline_events.session_event_count', 0))

        graph_evidence = GraphEvidence(relationships=graph_rels)
        behavioral_evidence = BehavioralEvidence(session_event_count=event_count)
        
        return AlertContextResponse(
            session_id=str(risk_row['session_id']),
            user=str(risk_row.get('user', 'Unknown')),
            pc=str(risk_row.get('pc', 'Unknown')),
            model_scores=model_scores,
            shap_evidence=shap_evidence,
            graph_evidence=graph_evidence,
            behavioral_evidence=behavioral_evidence
        )

    async def get_alert_explanation(self, session_id: str) -> Optional[AlertExplanationResponse]:
        # The explanation is pre-generated in graphrag_evidence.parquet for the top 20 sessions
        # For others, we synthesize a basic one or return 404. Let's return the basic one if not found.
        
        if self._df_risk is None or self._df_risk.empty:
            return None
            
        risk_matches = self._df_risk[self._df_risk['session_id'] == session_id]
        if risk_matches.empty:
            return None
            
        risk_row = risk_matches.iloc[0]
        
        # Check GraphRAG dataset for pre-generated explanation
        grounded_explanation = ""
        graph_context_dict = None
        
        if self._df_graph is not None and not self._df_graph.empty:
            graph_matches = self._df_graph[self._df_graph['session_id'] == session_id]
            if not graph_matches.empty:
                g_row = graph_matches.iloc[0]
                # In the json file it was saved as `generated_explanation`, but graphrag_evidence.parquet
                # does not contain `generated_explanation` (that was saved in the json).
                # Wait, graphrag_evidence.parquet contains `shap_top_features`, `timeline_events`, `graph_relationships`
                # Let's synthesize the deterministic string if needed, or extract it if we can.
                
                user_deg = g_row.get('graph_relationships.user_historical_pcs', 0)
                pc_deg = g_row.get('graph_relationships.pc_historical_users', 0)
                graph_context_dict = {
                    "user_historical_pcs": int(user_deg),
                    "pc_historical_users": int(pc_deg)
                }
                
                # We can't find `generated_explanation` in the parquet, so we rebuild a similar string.
                # Just to be safe, check if it exists:
                if 'generated_explanation' in g_row:
                    grounded_explanation = str(g_row['generated_explanation'])
                else:
                    event_cnt = g_row.get('timeline_events.session_event_count', 0)
                    u = str(risk_row.get('user'))
                    p = str(risk_row.get('pc'))
                    r = float(risk_row.get('final_risk_score'))
                    cl = str(risk_row.get('risk_level'))
                    grounded_explanation = (
                        f"Session {session_id[:8]}... (User: {u} on PC: {p}) was flagged with {cl} risk "
                        f"(Score: {r:.3f}). Structurally, {u} interacts with {user_deg} unique PCs historically, "
                        f"and {p} is accessed by {pc_deg} unique users. Operationally, the session comprises "
                        f"{event_cnt} distinct events."
                    )
        
        if not grounded_explanation:
            u = str(risk_row.get('user'))
            p = str(risk_row.get('pc'))
            r = float(risk_row.get('final_risk_score'))
            cl = str(risk_row.get('risk_level'))
            grounded_explanation = f"Session {session_id[:8]}... (User: {u} on PC: {p}) flagged with {cl} risk (Score: {r:.3f}). Detailed GraphRAG context was not pre-generated for this session."

        # Get SHAP top features
        top_shap_features = []
        if self._df_shap is not None and not self._df_shap.empty:
            shap_matches = self._df_shap[self._df_shap['session_id'] == session_id]
            for _, s_row in shap_matches.iterrows():
                top_shap_features.append(str(s_row['feature']))

        return AlertExplanationResponse(
            session_id=str(risk_row['session_id']),
            risk_level=str(risk_row.get('risk_level', 'UNKNOWN')),
            final_risk_score=float(risk_row.get('final_risk_score', 0.0)),
            model_agreement=int(risk_row.get('flag_count', 0)),
            top_shap_features=top_shap_features,
            graph_context=graph_context_dict,
            grounded_explanation=grounded_explanation
        )
