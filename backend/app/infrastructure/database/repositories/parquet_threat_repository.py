import os
import pathlib
import pandas as pd
from typing import Optional, Tuple, List
import structlog

from backend.app.application.interfaces.threat_repository import IThreatRepository
from backend.app.domain.models.threat import (
    ThreatSessionResponse,
    ThreatUserAggregationResponse
)

logger = structlog.get_logger("app.infrastructure.parquet_threat_repo")

class ParquetThreatRepository(IThreatRepository):
    """
    In-memory read-only repository powered by pandas over Parquet ML output files.
    """
    _instance = None
    _df: Optional[pd.DataFrame] = None
    _parquet_path: str = ""

    def __new__(cls, parquet_path: str):
        if cls._instance is None:
            cls._instance = super(ParquetThreatRepository, cls).__new__(cls)
            cls._instance._parquet_path = parquet_path
            cls._instance._load_data()
        return cls._instance

    def _load_data(self):
        try:
            logger.info("Loading Parquet threat dataset into memory", path=self._parquet_path)
            self._df = pd.read_parquet(self._parquet_path)
            
            # Ensure proper schema / fallback defaults
            # (assuming `final_risk_scores.parquet` structure)
            required_cols = [
                'session_id', 'user', 'pc', 'final_risk_score', 'risk_category',
                'flag_count', 'if_flag', 'lstm_flag', 'gnn_flag'
            ]
            for col in required_cols:
                if col not in self._df.columns:
                    logger.warning(f"Column '{col}' not found in parquet. Creating default.")
                    if col == 'risk_category':
                        self._df[col] = 'UNKNOWN'
                    elif 'flag' in col or 'count' in col:
                        self._df[col] = 0
                    elif col == 'final_risk_score':
                        self._df[col] = 0.0
                        
            # Normalize to match domain models
            if 'risk_category' in self._df.columns and 'risk_level' not in self._df.columns:
                self._df['risk_level'] = self._df['risk_category']
                
            logger.info("Threat dataset loaded successfully", rows=len(self._df))
        except Exception as e:
            logger.error("Failed to load Parquet threat dataset", error=str(e))
            self._df = pd.DataFrame() # Fallback to empty

    def _row_to_model(self, row: pd.Series) -> ThreatSessionResponse:
        return ThreatSessionResponse(
            session_id=str(row['session_id']),
            user=str(row.get('user', 'Unknown')),
            pc=str(row.get('pc', 'Unknown')),
            final_risk_score=float(row.get('final_risk_score', 0.0)),
            risk_level=str(row.get('risk_level', 'UNKNOWN')),
            flag_count=int(row.get('flag_count', 0)),
            if_flag=bool(row.get('if_flag', False)),
            lstm_flag=bool(row.get('lstm_flag', False)),
            gnn_flag=bool(row.get('gnn_flag', False))
        )

    async def get_threats(
        self,
        page: int = 1,
        page_size: int = 50,
        risk_level: Optional[str] = None,
        user: Optional[str] = None,
        pc: Optional[str] = None,
        min_risk_score: Optional[float] = None,
        sort_by: str = "final_risk_score",
        sort_desc: bool = True
    ) -> Tuple[List[ThreatSessionResponse], int]:
        
        if self._df is None or self._df.empty:
            return [], 0

        df_filtered = self._df

        if risk_level:
            df_filtered = df_filtered[df_filtered['risk_level'].str.upper() == risk_level.upper()]
        if user:
            df_filtered = df_filtered[df_filtered['user'] == user]
        if pc:
            df_filtered = df_filtered[df_filtered['pc'] == pc]
        if min_risk_score is not None:
            df_filtered = df_filtered[df_filtered['final_risk_score'] >= min_risk_score]

        # Sorting
        if sort_by in df_filtered.columns:
            df_filtered = df_filtered.sort_values(by=sort_by, ascending=not sort_desc)
        else:
            df_filtered = df_filtered.sort_values(by='final_risk_score', ascending=not sort_desc)

        total = len(df_filtered)
        
        # Pagination
        start_idx = (page - 1) * page_size
        end_idx = start_idx + page_size
        df_paged = df_filtered.iloc[start_idx:end_idx]

        items = [self._row_to_model(row) for _, row in df_paged.iterrows()]
        
        return items, total

    async def get_session(self, session_id: str) -> Optional[ThreatSessionResponse]:
        if self._df is None or self._df.empty:
            return None
            
        matches = self._df[self._df['session_id'] == session_id]
        if matches.empty:
            return None
            
        return self._row_to_model(matches.iloc[0])

    async def get_user_aggregation(self, user_id: str) -> Optional[ThreatUserAggregationResponse]:
        if self._df is None or self._df.empty:
            return None
            
        user_df = self._df[self._df['user'] == user_id]
        if user_df.empty:
            return None
            
        session_count = len(user_df)
        high_critical = len(user_df[user_df['risk_level'].isin(['HIGH', 'CRITICAL'])])
        mean_risk = float(user_df['final_risk_score'].mean())
        max_risk = float(user_df['final_risk_score'].max())
        avg_agreement = float(user_df['flag_count'].mean())
        
        return ThreatUserAggregationResponse(
            user=user_id,
            session_count=session_count,
            high_critical_count=high_critical,
            mean_risk=mean_risk,
            max_risk=max_risk,
            avg_model_agreement=avg_agreement
        )
