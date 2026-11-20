"""
run_feature_engineering.py
==========================
End-to-end execution and validation of the Feature Engineering pipeline.

Steps:
1. Run master_timeline pipeline (notebook 02 logic)
2. Run feature engineering pipeline (notebook 03 logic)
3. Validate all four output files
4. Print detailed report

Usage:
    python scripts/run_feature_engineering.py
"""
import os
import sys
import json
import uuid
import logging
import pathlib
import warnings
import traceback
from datetime import datetime

warnings.filterwarnings('ignore')

# ── Logging ────────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%H:%M:%S',
)
log = logging.getLogger('pipeline')

# ── Paths ──────────────────────────────────────────────────────────────────────
_script_dir  = pathlib.Path(os.path.abspath(__file__)).parent
_project_root = _script_dir.parent

CERT_DATASET_PATH = pathlib.Path(r'C:\datas')
PROCESSED_DIR     = _project_root / 'datasets' / 'processed'
TIMELINE_FILE     = PROCESSED_DIR / 'master_timeline.parquet'
IF_FEATURES_FILE  = PROCESSED_DIR / 'isolation_forest_features.parquet'
LSTM_SEQ_FILE     = PROCESSED_DIR / 'lstm_sequences.parquet'
GNN_NODES_FILE    = PROCESSED_DIR / 'gnn_nodes.parquet'
GNN_EDGES_FILE    = PROCESSED_DIR / 'gnn_edges.parquet'

PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

BUSINESS_HOURS_START = 7
BUSINESS_HOURS_END   = 19
EMAIL_CHUNK_SIZE     = 200_000
CONTENT_SNIPPET_CHARS = 256
TIMESTAMP_FORMAT      = '%m/%d/%Y %H:%M:%S'

FILE_MAGIC_MAP = {
    'D0-CF-11-E0-A1-B1-1A-E1': 'doc',
    '25-50-44-46-2D':           'pdf',
    'FF-D8':                    'jpg',
    '5A-44-4F-39':              'zip',
}

# ── Report accumulator ─────────────────────────────────────────────────────────
report_lines = []
issues       = []
fixes        = []

def rprint(msg=''):
    print(msg)
    report_lines.append(str(msg))

def section(title):
    rprint()
    rprint('=' * 70)
    rprint(f'  {title}')
    rprint('=' * 70)

def subsection(title):
    rprint()
    rprint(f'--- {title} ---')

def warn(msg):
    issues.append(msg)
    rprint(f'  WARNING: {msg}')

def fail(msg):
    issues.append(f'FAIL: {msg}')
    rprint(f'  FAIL: {msg}')

def ok(msg):
    rprint(f'  OK: {msg}')


# ==============================================================================
# PHASE 1: MASTER TIMELINE PIPELINE
# ==============================================================================

def run_master_timeline():
    import pandas as pd
    import numpy as np

    section('PHASE 1: Master Timeline Pipeline')

    if TIMELINE_FILE.exists():
        size_mb = TIMELINE_FILE.stat().st_size / 1024**2
        rprint(f'  master_timeline.parquet already exists ({size_mb:.1f} MB) -- skipping rebuild.')
        log.info(f'Skipping master timeline build; file exists at {TIMELINE_FILE}')
        return True

    log.info('Building master_timeline.parquet from scratch ...')

    def parse_dates(df, col='date'):
        return pd.to_datetime(df[col], format=TIMESTAMP_FORMAT, errors='coerce')

    def file_size_mb_str(path):
        return f'{path.stat().st_size / 1024**2:.1f} MB'

    # ── 4.1 logon.csv ──────────────────────────────────────────────────────────
    subsection('Loading logon.csv')
    logon_path = CERT_DATASET_PATH / 'logon.csv'
    log.info(f'  File: {file_size_mb_str(logon_path)}')
    logon_raw = pd.read_csv(logon_path, dtype=str)
    log.info(f'  Rows: {len(logon_raw):,}')

    LOGON_ACTIVITY_MAP = {'Logon': 'logon', 'Logoff': 'logoff'}
    logon_events = pd.DataFrame({
        'event_id':       logon_raw['id'],
        'timestamp':      parse_dates(logon_raw),
        'user':           logon_raw['user'],
        'pc':             logon_raw['pc'],
        'source_dataset': 'logon',
        'event_type':     logon_raw['activity'].map(LOGON_ACTIVITY_MAP)
                              .fillna(logon_raw['activity'].str.lower()),
        'event_details':  logon_raw['activity'].apply(
            lambda a: json.dumps({'activity': a})
        ),
    })
    del logon_raw
    ok(f'logon_events: {len(logon_events):,} rows')

    # ── 4.2 device.csv ─────────────────────────────────────────────────────────
    subsection('Loading device.csv')
    device_path = CERT_DATASET_PATH / 'device.csv'
    log.info(f'  File: {file_size_mb_str(device_path)}')
    device_raw = pd.read_csv(device_path, dtype=str)
    log.info(f'  Rows: {len(device_raw):,}')

    DEVICE_ACTIVITY_MAP = {'Connect': 'device_connect', 'Disconnect': 'device_disconnect'}
    device_events = pd.DataFrame({
        'event_id':       device_raw['id'],
        'timestamp':      parse_dates(device_raw),
        'user':           device_raw['user'],
        'pc':             device_raw['pc'],
        'source_dataset': 'device',
        'event_type':     device_raw['activity'].map(DEVICE_ACTIVITY_MAP)
                              .fillna(device_raw['activity'].str.lower()),
        'event_details':  device_raw['activity'].apply(
            lambda a: json.dumps({'activity': a})
        ),
    })
    del device_raw
    ok(f'device_events: {len(device_events):,} rows')

    # ── 4.3 file.csv ───────────────────────────────────────────────────────────
    subsection('Loading file.csv')
    file_path = CERT_DATASET_PATH / 'file.csv'
    log.info(f'  File: {file_size_mb_str(file_path)}')
    file_raw = pd.read_csv(file_path, dtype=str)
    log.info(f'  Rows: {len(file_raw):,}')

    _magic_hex = file_raw['content'].str.split(' ', n=1).str[0].fillna('')
    _ext       = file_raw['filename'].str.extract(r'(\.\w+)$', expand=False).fillna('')
    _ftype     = _magic_hex.map(FILE_MAGIC_MAP).fillna('unknown')
    _snip      = file_raw['content'].str[:CONTENT_SNIPPET_CHARS]

    def _build_file_details(t):
        fn, ext, magic, ftype, snip = t
        return json.dumps({
            'filename':           fn,
            'file_extension':     ext,
            'file_magic_hex':     magic,
            'inferred_file_type': ftype,
            'content_snippet':    snip,
        })

    file_events = pd.DataFrame({
        'event_id':       file_raw['id'],
        'timestamp':      parse_dates(file_raw),
        'user':           file_raw['user'],
        'pc':             file_raw['pc'],
        'source_dataset': 'file',
        'event_type':     'file_access',
        'event_details':  list(map(_build_file_details,
                                   zip(file_raw['filename'], _ext, _magic_hex, _ftype, _snip))),
    })
    del file_raw, _magic_hex, _ext, _ftype, _snip
    ok(f'file_events: {len(file_events):,} rows')

    # ── 4.4 email.csv (chunked) ────────────────────────────────────────────────
    subsection('Loading email.csv (chunked)')
    email_path = CERT_DATASET_PATH / 'email.csv'
    log.info(f'  File: {file_size_mb_str(email_path)}')

    def _build_email_details(row):
        return json.dumps({
            'to':              row['to']          if pd.notna(row.get('to'))          else None,
            'cc':              row['cc']          if pd.notna(row.get('cc'))          else None,
            'bcc':             row['bcc']         if pd.notna(row.get('bcc'))         else None,
            'from_addr':       row['from']        if pd.notna(row.get('from'))        else None,
            'size_bytes':      int(row['size'])   if pd.notna(row.get('size'))        else None,
            'attachments':     int(row['attachments']) if pd.notna(row.get('attachments')) else None,
            'content_snippet': row['content'][:CONTENT_SNIPPET_CHARS]
                               if isinstance(row.get('content'), str) else None,
        })

    def _map_email_chunk(chunk):
        return pd.DataFrame({
            'event_id':       chunk['id'],
            'timestamp':      parse_dates(chunk),
            'user':           chunk['user'],
            'pc':             chunk['pc'],
            'source_dataset': 'email',
            'event_type':     'email_sent',
            'event_details':  chunk.apply(_build_email_details, axis=1),
        })

    email_chunks = []
    total_email_rows = 0
    with pd.read_csv(
        email_path,
        dtype={'size': 'Int64', 'attachments': 'Int64'},
        chunksize=EMAIL_CHUNK_SIZE,
    ) as reader:
        for i, chunk in enumerate(reader):
            mapped = _map_email_chunk(chunk)
            email_chunks.append(mapped)
            total_email_rows += len(mapped)
            log.info(f'    Chunk {i+1:>3}: {len(chunk):,} rows (cumulative: {total_email_rows:,})')
            del chunk, mapped

    email_events = pd.concat(email_chunks, ignore_index=True)
    del email_chunks
    ok(f'email_events: {len(email_events):,} rows')

    # ── 4.5 psychometric.csv ───────────────────────────────────────────────────
    subsection('Loading psychometric.csv')
    psych_path = CERT_DATASET_PATH / 'psychometric.csv'
    psych_raw  = pd.read_csv(psych_path)
    psychometric = psych_raw[['user_id','O','C','E','A','N']].rename(columns={
        'user_id': 'user',
        'O': 'psych_openness',
        'C': 'psych_conscientiousness',
        'E': 'psych_extraversion',
        'A': 'psych_agreeableness',
        'N': 'psych_neuroticism',
    }).copy()
    del psych_raw
    ok(f'psychometric: {len(psychometric):,} users')

    # ── 5. Concatenate ─────────────────────────────────────────────────────────
    subsection('Concatenating event sources')
    for src, df in [('logon', logon_events), ('device', device_events),
                    ('file', file_events), ('email', email_events)]:
        log.info(f'  {src:>8}: {len(df):>12,} events')

    timeline = pd.concat(
        [logon_events, device_events, file_events, email_events],
        ignore_index=True,
    )
    del logon_events, device_events, file_events, email_events
    total = len(timeline)
    ok(f'Total events: {total:,}')

    # ── 6. Join psychometric ───────────────────────────────────────────────────
    subsection('Joining psychometric dimension')
    timeline = timeline.merge(psychometric, on='user', how='left')
    assert len(timeline) == total
    ok(f'Post-join shape: {timeline.shape}')

    # ── 7. Derived fields ──────────────────────────────────────────────────────
    subsection('Computing temporal derived fields')
    timeline['hour_of_day']    = timeline['timestamp'].dt.hour.astype('Int8')
    timeline['day_of_week']    = timeline['timestamp'].dt.dayofweek.astype('Int8')
    timeline['is_after_hours'] = (
        (timeline['hour_of_day'] < BUSINESS_HOURS_START) |
        (timeline['hour_of_day'] >= BUSINESS_HOURS_END)
    )
    timeline['is_weekend'] = timeline['day_of_week'] >= 5
    ok(f'After-hours: {timeline["is_after_hours"].sum():,}  Weekend: {timeline["is_weekend"].sum():,}')

    # ── 7.2 Session ID assignment ──────────────────────────────────────────────
    subsection('Reconstructing sessions from logon/logoff events')
    logon_logoff = (
        timeline[timeline['source_dataset'] == 'logon']
        [['user', 'pc', 'timestamp', 'event_type']]
        .sort_values(['user', 'pc', 'timestamp'])
        .reset_index(drop=True)
    )

    # NOTE: pandas 3.0 removed group-key columns from the group DataFrame passed
    # to apply(). We use an explicit for-loop to avoid this breaking change.
    sessions_list = []
    for (user_val, pc_val), group in logon_logoff.groupby(['user', 'pc'], sort=True):
        open_logon = None
        for _, row in group.iterrows():
            if row['event_type'] == 'logon':
                if open_logon is not None:
                    # Consecutive logon without logoff — close previous implicitly
                    sessions_list.append({
                        'user': user_val, 'pc': pc_val,
                        'session_start': open_logon,
                        'session_end': row['timestamp'],
                        'session_id': str(uuid.uuid4()),
                    })
                open_logon = row['timestamp']
            elif row['event_type'] == 'logoff':
                if open_logon is not None:
                    sessions_list.append({
                        'user': user_val, 'pc': pc_val,
                        'session_start': open_logon,
                        'session_end': row['timestamp'],
                        'session_id': str(uuid.uuid4()),
                    })
                    open_logon = None
        # Handle trailing open session with no matching logoff
        if open_logon is not None:
            sessions_list.append({
                'user': user_val, 'pc': pc_val,
                'session_start': open_logon,
                'session_end': pd.NaT,
                'session_id': str(uuid.uuid4()),
            })

    sessions = pd.DataFrame(sessions_list).reset_index(drop=True)
    del logon_logoff
    ok(f'Sessions reconstructed: {len(sessions):,}')

    # ── Assign session_id via merge_asof ───────────────────────────────────────
    subsection('Assigning session_id via merge_asof')
    timeline_sorted  = timeline.sort_values('timestamp').reset_index(drop=True)
    sessions_sorted  = sessions.sort_values('session_start').reset_index(drop=True)

    timeline_with_sid = pd.merge_asof(
        timeline_sorted,
        sessions_sorted[['user','pc','session_start','session_end','session_id']],
        left_on='timestamp',
        right_on='session_start',
        by=['user', 'pc'],
        direction='backward',
    )
    del timeline_sorted, sessions_sorted

    beyond_end = (
        timeline_with_sid['session_end'].notna() &
        (timeline_with_sid['timestamp'] > timeline_with_sid['session_end'])
    )
    timeline_with_sid.loc[beyond_end, 'session_id']    = None
    timeline_with_sid.loc[beyond_end, 'session_start'] = pd.NaT
    timeline_with_sid.loc[beyond_end, 'session_end']   = pd.NaT

    timeline_with_sid['within_session'] = timeline_with_sid['session_id'].notna()
    n_in  = timeline_with_sid['within_session'].sum()
    n_out = (~timeline_with_sid['within_session']).sum()
    ok(f'Events within session: {n_in:,}  ({100*n_in/len(timeline_with_sid):.1f}%)')
    ok(f'Events outside session: {n_out:,}  ({100*n_out/len(timeline_with_sid):.1f}%)')

    timeline = timeline_with_sid.drop(columns=['session_start','session_end'])
    del timeline_with_sid

    # ── 8. Sort ────────────────────────────────────────────────────────────────
    subsection('Sorting by (user, timestamp)')
    FINAL_COLUMNS = [
        'event_id', 'timestamp', 'user', 'pc',
        'source_dataset', 'event_type', 'event_details',
        'psych_openness', 'psych_conscientiousness', 'psych_extraversion',
        'psych_agreeableness', 'psych_neuroticism',
        'session_id', 'is_after_hours', 'is_weekend', 'day_of_week', 'hour_of_day', 'within_session',
    ]
    timeline = (
        timeline
        .sort_values(['user', 'timestamp'], ascending=[True, True])
        .reset_index(drop=True)
        [FINAL_COLUMNS]
    )
    ok(f'Final timeline shape: {timeline.shape}')

    # ── 9. Save ────────────────────────────────────────────────────────────────
    subsection('Saving master_timeline.parquet')
    timeline.to_parquet(TIMELINE_FILE, index=False, compression='snappy', engine='pyarrow')
    size_mb = TIMELINE_FILE.stat().st_size / 1024**2
    ok(f'Saved: {TIMELINE_FILE} ({size_mb:.1f} MB)')

    return True


# ==============================================================================
# PHASE 2: FEATURE ENGINEERING PIPELINE
# ==============================================================================

def run_feature_engineering():
    import pandas as pd
    import numpy as np

    section('PHASE 2: Feature Engineering Pipeline')

    # ── Load Master Timeline ───────────────────────────────────────────────────
    subsection('Loading Master Timeline')
    log.info(f'Reading {TIMELINE_FILE} ...')
    timeline = pd.read_parquet(TIMELINE_FILE, engine='pyarrow')
    ok(f'Loaded: {timeline.shape}  --  {timeline.memory_usage(deep=True).sum()/1024**2:.1f} MB')

    rprint(f'  Columns: {list(timeline.columns)}')
    rprint(f'  Event types:')
    for et, cnt in timeline['event_type'].value_counts().items():
        rprint(f'    {et}: {cnt:,}')
    rprint(f'  Unique sessions : {timeline["session_id"].nunique():,}')
    rprint(f'  Unique users    : {timeline["user"].nunique():,}')
    rprint(f'  Unique PCs      : {timeline["pc"].nunique():,}')

    # ── Integer encoding for event_type ───────────────────────────────────────
    EVENT_TYPES = sorted(timeline['event_type'].dropna().unique().tolist())
    EVENT_TYPE_ENCODER = {et: i for i, et in enumerate(EVENT_TYPES)}
    EVENT_TYPE_DECODER = {i: et for et, i in EVENT_TYPE_ENCODER.items()}
    timeline['event_type_int'] = timeline['event_type'].map(EVENT_TYPE_ENCODER)
    rprint(f'  Event type encoding: {EVENT_TYPE_ENCODER}')

    # ──────────────────────────────────────────────────────────────────────────
    # 4. ISOLATION FOREST FEATURES
    # ──────────────────────────────────────────────────────────────────────────
    subsection('Building Isolation Forest Features')

    in_session = timeline[timeline['session_id'].notna()].copy()
    out_count  = timeline['session_id'].isna().sum()
    ok(f'Events with session_id : {len(in_session):,}')
    ok(f'Events without session_id: {out_count:,} (excluded)')

    # Event type count features
    event_pivots = (
        in_session.groupby(['session_id', 'event_type'])
        .size()
        .unstack(fill_value=0)
        .rename(columns={
            'logon':             'login_count',
            'logoff':            'logout_count',
            'file_access':       'file_access_count',
            'device_connect':    'usb_connect_count',
            'device_disconnect': 'usb_disconnect_count',
            'email_sent':        'email_sent_count',
        })
    )
    for col in ['login_count','logout_count','file_access_count',
                'usb_connect_count','usb_disconnect_count','email_sent_count']:
        if col not in event_pivots.columns:
            event_pivots[col] = 0

    # Per-session aggregates
    agg_df = in_session.groupby('session_id').agg(
        user               = ('user',             'first'),
        pc                 = ('pc',               'first'),
        total_events       = ('event_id',          'count'),
        after_hours_events = ('is_after_hours',    'sum'),
        weekend_events     = ('is_weekend',        'sum'),
        unique_pcs         = ('pc',               'nunique'),
        session_start_ts   = ('timestamp',         'min'),
        session_end_ts     = ('timestamp',         'max'),
        psych_openness          = ('psych_openness',          'first'),
        psych_conscientiousness = ('psych_conscientiousness', 'first'),
        psych_extraversion      = ('psych_extraversion',      'first'),
        psych_agreeableness     = ('psych_agreeableness',     'first'),
        psych_neuroticism       = ('psych_neuroticism',       'first'),
    )

    agg_df['session_duration_minutes'] = (
        (agg_df['session_end_ts'] - agg_df['session_start_ts'])
        .dt.total_seconds() / 60
    ).round(2)
    agg_df = agg_df.drop(columns=['session_start_ts', 'session_end_ts'])

    # Join pivot + aggregates
    if_features = agg_df.join(event_pivots, how='left').reset_index()

    count_cols = ['login_count','logout_count','file_access_count',
                  'usb_connect_count','usb_disconnect_count','email_sent_count']
    if_features[count_cols] = if_features[count_cols].fillna(0).astype(int)
    if_features['after_hours_events'] = if_features['after_hours_events'].fillna(0).astype(int)
    if_features['weekend_events']     = if_features['weekend_events'].fillna(0).astype(int)

    IF_COLUMNS = [
        'session_id', 'user', 'pc',
        'total_events', 'login_count', 'logout_count',
        'file_access_count', 'usb_connect_count', 'usb_disconnect_count',
        'email_sent_count', 'after_hours_events', 'weekend_events',
        'session_duration_minutes', 'unique_pcs',
        'psych_openness', 'psych_conscientiousness', 'psych_extraversion',
        'psych_agreeableness', 'psych_neuroticism',
    ]
    extra_cols = [c for c in if_features.columns if c not in IF_COLUMNS]
    if_features = if_features[IF_COLUMNS + extra_cols]
    ok(f'IF features shape: {if_features.shape}')

    # ──────────────────────────────────────────────────────────────────────────
    # 5. LSTM SEQUENCES
    # ──────────────────────────────────────────────────────────────────────────
    subsection('Building LSTM Sequences')

    in_session_lstm = (
        timeline[timeline['session_id'].notna()]
        [['session_id','user','pc','timestamp',
          'event_type_int','hour_of_day','day_of_week',
          'is_after_hours','is_weekend',
          'psych_openness','psych_conscientiousness','psych_extraversion',
          'psych_agreeableness','psych_neuroticism']]
        .copy()
    )
    in_session_lstm['is_after_hours'] = in_session_lstm['is_after_hours'].astype(int)
    in_session_lstm['is_weekend']     = in_session_lstm['is_weekend'].astype(int)
    for col in ['event_type_int','hour_of_day','day_of_week']:
        in_session_lstm[col] = pd.to_numeric(in_session_lstm[col], errors='coerce').fillna(0).astype(int)

    ok(f'Events for LSTM: {len(in_session_lstm):,}')

    def _agg_session(grp):
        return pd.Series({
            'user':              grp['user'].iloc[0],
            'pc':                grp['pc'].iloc[0],
            'seq_length':        len(grp),
            'event_type_seq':    grp['event_type_int'].tolist(),
            'hour_of_day_seq':   grp['hour_of_day'].tolist(),
            'day_of_week_seq':   grp['day_of_week'].tolist(),
            'is_after_hours_seq': grp['is_after_hours'].tolist(),
            'is_weekend_seq':    grp['is_weekend'].tolist(),
            'psych_openness':          grp['psych_openness'].iloc[0],
            'psych_conscientiousness': grp['psych_conscientiousness'].iloc[0],
            'psych_extraversion':      grp['psych_extraversion'].iloc[0],
            'psych_agreeableness':     grp['psych_agreeableness'].iloc[0],
            'psych_neuroticism':       grp['psych_neuroticism'].iloc[0],
        })

    lstm_sequences = (
        in_session_lstm.groupby('session_id', sort=False)
        .apply(_agg_session)
        .reset_index()
    )
    ok(f'LSTM sequences shape: {lstm_sequences.shape}')

    # ──────────────────────────────────────────────────────────────────────────
    # 6. GNN GRAPH DATA
    # ──────────────────────────────────────────────────────────────────────────
    subsection('Building GNN Graph Data')

    # User nodes
    user_agg = timeline.groupby('user').agg(
        total_events     = ('event_id',        'count'),
        total_sessions   = ('session_id',      'nunique'),
        unique_pcs_used  = ('pc',             'nunique'),
        after_hours_sum  = ('is_after_hours',  'sum'),
        weekend_sum      = ('is_weekend',      'sum'),
        email_sent_count = ('event_type',      lambda x: (x == 'email_sent').sum()),
        file_access_count= ('event_type',      lambda x: (x == 'file_access').sum()),
        usb_connect_count= ('event_type',      lambda x: (x == 'device_connect').sum()),
        psych_openness          = ('psych_openness',          'first'),
        psych_conscientiousness = ('psych_conscientiousness', 'first'),
        psych_extraversion      = ('psych_extraversion',      'first'),
        psych_agreeableness     = ('psych_agreeableness',     'first'),
        psych_neuroticism       = ('psych_neuroticism',       'first'),
    ).reset_index()
    user_agg['after_hours_ratio'] = (user_agg['after_hours_sum'] / user_agg['total_events']).round(4)
    user_agg['weekend_ratio']     = (user_agg['weekend_sum']     / user_agg['total_events']).round(4)
    user_agg = user_agg.drop(columns=['after_hours_sum', 'weekend_sum'])
    user_agg = user_agg.reset_index(drop=True)
    user_agg.insert(0, 'node_id',   user_agg.index)
    user_agg.insert(1, 'node_type', 'user')
    user_agg.rename(columns={'user': 'name'}, inplace=True)
    ok(f'User nodes: {len(user_agg):,}')

    # PC nodes
    pc_agg = timeline.groupby('pc').agg(
        total_events    = ('event_id',       'count'),
        total_sessions  = ('session_id',     'nunique'),
        unique_users    = ('user',           'nunique'),
        after_hours_sum = ('is_after_hours', 'sum'),
        weekend_sum     = ('is_weekend',     'sum'),
    ).reset_index()
    pc_agg['after_hours_ratio'] = (pc_agg['after_hours_sum'] / pc_agg['total_events']).round(4)
    pc_agg['weekend_ratio']     = (pc_agg['weekend_sum']     / pc_agg['total_events']).round(4)
    pc_agg = pc_agg.drop(columns=['after_hours_sum', 'weekend_sum'])
    n_users = len(user_agg)
    pc_agg  = pc_agg.reset_index(drop=True)
    pc_agg.insert(0, 'node_id',   pc_agg.index + n_users)
    pc_agg.insert(1, 'node_type', 'pc')
    pc_agg.rename(columns={'pc': 'name'}, inplace=True)
    ok(f'PC nodes: {len(pc_agg):,}')

    # Unified node table
    gnn_nodes = pd.concat([user_agg, pc_agg], ignore_index=True, sort=False)
    ok(f'Total GNN nodes: {len(gnn_nodes):,}')

    # GNN edges
    user_to_node_id = dict(zip(user_agg['name'], user_agg['node_id']))
    pc_to_node_id   = dict(zip(pc_agg['name'],  pc_agg['node_id']))

    edge_agg = timeline.groupby(['user', 'pc']).agg(
        session_count    = ('session_id',     'nunique'),
        total_events     = ('event_id',       'count'),
        after_hours_sum  = ('is_after_hours', 'sum'),
        usb_connect_count= ('event_type',     lambda x: (x == 'device_connect').sum()),
        email_sent_count = ('event_type',     lambda x: (x == 'email_sent').sum()),
        file_access_count= ('event_type',     lambda x: (x == 'file_access').sum()),
    ).reset_index()
    edge_agg['after_hours_ratio'] = (edge_agg['after_hours_sum'] / edge_agg['total_events']).round(4)
    edge_agg = edge_agg.drop(columns=['after_hours_sum'])
    edge_agg['src_node_id'] = edge_agg['user'].map(user_to_node_id)
    edge_agg['dst_node_id'] = edge_agg['pc'].map(pc_to_node_id)
    edge_agg['relation']    = 'uses'

    unmapped = edge_agg[['src_node_id','dst_node_id']].isnull().any(axis=1).sum()
    if unmapped > 0:
        warn(f'{unmapped} edges have unmapped node IDs')
    else:
        ok('All edge node IDs mapped successfully')

    gnn_edges = edge_agg[[
        'src_node_id', 'dst_node_id', 'relation',
        'user', 'pc',
        'session_count', 'total_events', 'after_hours_ratio',
        'usb_connect_count', 'email_sent_count', 'file_access_count',
    ]].copy()
    ok(f'GNN edges: {len(gnn_edges):,}')

    # ── Save all outputs ───────────────────────────────────────────────────────
    subsection('Saving all output files')
    if_features.to_parquet(IF_FEATURES_FILE, index=False, compression='snappy', engine='pyarrow')
    ok(f'Saved: {IF_FEATURES_FILE.name}  ({IF_FEATURES_FILE.stat().st_size/1024:.1f} KB)')

    lstm_sequences.to_parquet(LSTM_SEQ_FILE, index=False, compression='snappy', engine='pyarrow')
    ok(f'Saved: {LSTM_SEQ_FILE.name}  ({LSTM_SEQ_FILE.stat().st_size/1024:.1f} KB)')

    gnn_nodes.to_parquet(GNN_NODES_FILE, index=False, compression='snappy', engine='pyarrow')
    ok(f'Saved: {GNN_NODES_FILE.name}  ({GNN_NODES_FILE.stat().st_size/1024:.1f} KB)')

    gnn_edges.to_parquet(GNN_EDGES_FILE, index=False, compression='snappy', engine='pyarrow')
    ok(f'Saved: {GNN_EDGES_FILE.name}  ({GNN_EDGES_FILE.stat().st_size/1024:.1f} KB)')

    return {
        'if_features':   if_features,
        'lstm_sequences': lstm_sequences,
        'gnn_nodes':     gnn_nodes,
        'gnn_edges':     gnn_edges,
        'user_agg':      user_agg,
        'pc_agg':        pc_agg,
        'event_type_decoder': EVENT_TYPE_DECODER,
        'timeline':      timeline,
    }


# ==============================================================================
# PHASE 3: VALIDATION
# ==============================================================================

def validate_outputs(artifacts):
    import pandas as pd
    import numpy as np

    section('PHASE 3: Validation')

    if_features    = artifacts['if_features']
    lstm_sequences = artifacts['lstm_sequences']
    gnn_nodes      = artifacts['gnn_nodes']
    gnn_edges      = artifacts['gnn_edges']
    user_agg       = artifacts['user_agg']
    pc_agg         = artifacts['pc_agg']
    EVENT_TYPE_DECODER = artifacts['event_type_decoder']
    timeline       = artifacts['timeline']

    # ── 3.1 File existence & re-open ──────────────────────────────────────────
    subsection('File existence and re-open check')
    output_files = {
        'isolation_forest_features.parquet': IF_FEATURES_FILE,
        'lstm_sequences.parquet':            LSTM_SEQ_FILE,
        'gnn_nodes.parquet':                 GNN_NODES_FILE,
        'gnn_edges.parquet':                 GNN_EDGES_FILE,
    }
    reloaded = {}
    for name, path in output_files.items():
        if not path.exists():
            fail(f'{name} does not exist')
        else:
            size_kb = path.stat().st_size / 1024
            try:
                df_reload = pd.read_parquet(path, engine='pyarrow')
                ok(f'{name}: exists | {len(df_reload):,} rows | {len(df_reload.columns)} cols | {size_kb:.1f} KB')
                reloaded[name] = df_reload
            except Exception as e:
                fail(f'{name} cannot be re-opened: {e}')

    # ── 3.2 Isolation Forest Features ─────────────────────────────────────────
    subsection('Isolation Forest Features -- Schema & Content Validation')
    REQUIRED_IF_COLS = [
        'total_events', 'login_count', 'logout_count', 'file_access_count',
        'usb_connect_count', 'usb_disconnect_count', 'email_sent_count',
        'after_hours_events', 'weekend_events', 'session_duration_minutes', 'unique_pcs',
    ]
    rprint(f'  Rows    : {len(if_features):,}')
    rprint(f'  Columns : {list(if_features.columns)}')

    if len(if_features) == 0:
        fail('IF features dataset is EMPTY')
    else:
        ok(f'Non-empty: {len(if_features):,} rows')

    for col in REQUIRED_IF_COLS:
        if col not in if_features.columns:
            fail(f'IF features missing required column: {col}')
        else:
            ok(f'Required column present: {col}')

    # Null check
    null_counts = if_features.isnull().sum()
    non_zero_nulls = null_counts[null_counts > 0]
    if len(non_zero_nulls) == 0:
        ok('No null values in IF features')
    else:
        for col, cnt in non_zero_nulls.items():
            if col.startswith('psych_'):
                warn(f'IF features: {cnt} nulls in {col} (users without psychometric data)')
            else:
                fail(f'IF features: unexpected {cnt} nulls in {col}')

    # Duplicate sessions
    dup_sessions = if_features.duplicated(subset='session_id').sum()
    if dup_sessions > 0:
        fail(f'IF features: {dup_sessions} duplicate session_ids')
    else:
        ok('No duplicate session_ids in IF features')

    # Value range checks
    numeric_cols = if_features[REQUIRED_IF_COLS].select_dtypes(include='number')
    neg_counts = (numeric_cols < 0).any().any()
    if neg_counts:
        fail('IF features: negative count values detected')
    else:
        ok('No negative count values in IF features')

    # Sample rows
    rprint()
    rprint('  Sample rows (IF features, first 5):')
    preview_cols = ['session_id','user','pc','total_events','login_count','file_access_count',
                    'email_sent_count','after_hours_events','session_duration_minutes']
    available_cols = [c for c in preview_cols if c in if_features.columns]
    rprint(if_features[available_cols].head(5).to_string(index=False))

    # Statistics
    rprint()
    rprint('  Feature statistics:')
    numeric_if = if_features.select_dtypes(include='number').columns.tolist()
    rprint(if_features[numeric_if].describe().T[['mean','std','min','max']].round(2).to_string())

    # ── 3.3 LSTM Sequences ────────────────────────────────────────────────────
    subsection('LSTM Sequences -- Schema & Sequence Validation')
    REQUIRED_LSTM_COLS = [
        'session_id', 'event_type_seq', 'hour_of_day_seq',
        'day_of_week_seq', 'is_after_hours_seq', 'is_weekend_seq',
    ]
    rprint(f'  Rows    : {len(lstm_sequences):,}')
    rprint(f'  Columns : {list(lstm_sequences.columns)}')

    if len(lstm_sequences) == 0:
        fail('LSTM sequences dataset is EMPTY')
    else:
        ok(f'Non-empty: {len(lstm_sequences):,} sequences')

    for col in REQUIRED_LSTM_COLS:
        if col not in lstm_sequences.columns:
            fail(f'LSTM sequences missing required column: {col}')
        else:
            ok(f'Required column present: {col}')

    # Sequence length validation
    if 'seq_length' in lstm_sequences.columns:
        zero_len = (lstm_sequences['seq_length'] == 0).sum()
        if zero_len > 0:
            fail(f'LSTM: {zero_len} sequences with seq_length=0')
        else:
            ok('No zero-length sequences')

        rprint(f'  Seq length: min={lstm_sequences["seq_length"].min()}'
               f'  mean={lstm_sequences["seq_length"].mean():.1f}'
               f'  max={lstm_sequences["seq_length"].max()}')

    # Sequence list length consistency
    if 'event_type_seq' in lstm_sequences.columns and 'seq_length' in lstm_sequences.columns:
        sample_ok = True
        for idx, row in lstm_sequences.head(100).iterrows():
            actual_len = len(row['event_type_seq'])
            if actual_len != row['seq_length']:
                fail(f'LSTM: seq_length mismatch at session {row.get("session_id","?")}:'
                     f' claimed {row["seq_length"]} but event_type_seq has {actual_len} elements')
                sample_ok = False
                break
        if sample_ok:
            ok('Sequence length consistent with event_type_seq (first 100 checked)')

    # Chronological order verification
    rprint()
    rprint('  Verifying chronological order of sequences ...')
    if timeline is not None:
        in_sess = timeline[timeline['session_id'].notna()][['session_id','timestamp']].copy()
        in_sess['timestamp'] = pd.to_datetime(in_sess['timestamp'])

        def check_order(grp):
            ts = grp['timestamp'].values
            return bool((ts[:-1] <= ts[1:]).all()) if len(ts) > 1 else True

        order_check = in_sess.groupby('session_id').apply(check_order)
        out_of_order = (~order_check).sum()
        if out_of_order > 0:
            fail(f'LSTM: {out_of_order} sessions have events not in chronological order')
        else:
            ok(f'All {len(order_check):,} sessions verified as chronologically ordered')

    # Event type range
    if 'event_type_seq' in lstm_sequences.columns:
        all_ints = []
        for seq in lstm_sequences['event_type_seq'].head(1000):
            all_ints.extend(seq)
        valid_ints = set(EVENT_TYPE_DECODER.keys())
        invalid    = set(all_ints) - valid_ints
        if invalid:
            fail(f'LSTM: unexpected event type integers found: {invalid}')
        else:
            ok(f'All event type integers in valid range: {sorted(valid_ints)}')

    # Duplicate session_ids
    dup_lstm = lstm_sequences.duplicated(subset='session_id').sum()
    if dup_lstm > 0:
        fail(f'LSTM: {dup_lstm} duplicate session_ids')
    else:
        ok('No duplicate session_ids in LSTM sequences')

    # Sample
    rprint()
    rprint('  Sample sequences (first 5):')
    preview = lstm_sequences[['session_id','user','pc','seq_length','event_type_seq']].head(5).copy()
    preview['event_type_seq'] = preview['event_type_seq'].apply(
        lambda x: str(x[:10]) + ('...' if len(x) > 10 else '')
    )
    rprint(preview.to_string(index=False))

    # ── 3.4 GNN Nodes ─────────────────────────────────────────────────────────
    subsection('GNN Nodes -- Schema & Content Validation')
    rprint(f'  Total rows : {len(gnn_nodes):,}')
    rprint(f'  Columns    : {list(gnn_nodes.columns)}')

    if len(gnn_nodes) == 0:
        fail('GNN nodes dataset is EMPTY')
    else:
        ok(f'Non-empty: {len(gnn_nodes):,} nodes')

    # Node type distribution
    if 'node_type' in gnn_nodes.columns:
        nt_counts = gnn_nodes['node_type'].value_counts()
        rprint(f'  Node types: {nt_counts.to_dict()}')
        if 'user' not in nt_counts:
            fail('GNN nodes: no user nodes found')
        else:
            ok(f'User nodes: {nt_counts.get("user",0):,}')
        if 'pc' not in nt_counts:
            fail('GNN nodes: no PC nodes found')
        else:
            ok(f'PC nodes: {nt_counts.get("pc",0):,}')

    # node_id uniqueness
    if 'node_id' in gnn_nodes.columns:
        dup_nodes = gnn_nodes.duplicated(subset='node_id').sum()
        if dup_nodes > 0:
            fail(f'GNN nodes: {dup_nodes} duplicate node_ids')
        else:
            ok('No duplicate node_ids')

        # node_ids should be 0..N-1
        expected = set(range(len(gnn_nodes)))
        actual   = set(gnn_nodes['node_id'].tolist())
        if expected != actual:
            fail(f'GNN nodes: node_id range is not 0..{len(gnn_nodes)-1}')
        else:
            ok(f'node_ids are contiguous 0..{len(gnn_nodes)-1}')

    # Sample
    rprint()
    rprint('  User nodes sample (first 5):')
    user_nodes = gnn_nodes[gnn_nodes['node_type'] == 'user']
    rprint(user_nodes.head(5).to_string(index=False))
    rprint()
    rprint('  PC nodes sample (first 5):')
    pc_nodes = gnn_nodes[gnn_nodes['node_type'] == 'pc']
    rprint(pc_nodes.head(5).to_string(index=False))

    # ── 3.5 GNN Edges ─────────────────────────────────────────────────────────
    subsection('GNN Edges -- Schema & Reference Validation')
    rprint(f'  Rows    : {len(gnn_edges):,}')
    rprint(f'  Columns : {list(gnn_edges.columns)}')

    if len(gnn_edges) == 0:
        fail('GNN edges dataset is EMPTY')
    else:
        ok(f'Non-empty: {len(gnn_edges):,} edges')

    # All edges must reference valid node_ids
    if 'node_id' in gnn_nodes.columns and 'src_node_id' in gnn_edges.columns and 'dst_node_id' in gnn_edges.columns:
        valid_node_ids = set(gnn_nodes['node_id'].tolist())
        invalid_src = set(gnn_edges['src_node_id'].dropna().astype(int).tolist()) - valid_node_ids
        invalid_dst = set(gnn_edges['dst_node_id'].dropna().astype(int).tolist()) - valid_node_ids

        if invalid_src:
            fail(f'GNN edges: {len(invalid_src)} invalid src_node_ids: {list(invalid_src)[:5]}')
        else:
            ok('All src_node_ids reference valid nodes')
        if invalid_dst:
            fail(f'GNN edges: {len(invalid_dst)} invalid dst_node_ids: {list(invalid_dst)[:5]}')
        else:
            ok('All dst_node_ids reference valid nodes')

    # Relation type
    if 'relation' in gnn_edges.columns:
        rel_counts = gnn_edges['relation'].value_counts()
        rprint(f'  Edge relations: {rel_counts.to_dict()}')
        if set(rel_counts.index) != {'uses'}:
            warn(f'GNN edges: unexpected relation types: {set(rel_counts.index)}')
        else:
            ok("All edges have relation='uses'")

    # Null checks on node IDs
    null_src = gnn_edges['src_node_id'].isnull().sum()
    null_dst = gnn_edges['dst_node_id'].isnull().sum()
    if null_src > 0:
        fail(f'GNN edges: {null_src} null src_node_ids')
    else:
        ok('No null src_node_ids')
    if null_dst > 0:
        fail(f'GNN edges: {null_dst} null dst_node_ids')
    else:
        ok('No null dst_node_ids')

    # Sample
    rprint()
    rprint('  Edge sample (first 5):')
    rprint(gnn_edges.head(5).to_string(index=False))

    # ── 3.6 Cross-dataset consistency ─────────────────────────────────────────
    subsection('Cross-dataset Consistency Checks')

    # IF features and LSTM sequences should have same session count
    if_session_ids   = set(if_features['session_id'].tolist())
    lstm_session_ids = set(lstm_sequences['session_id'].tolist())

    rprint(f'  IF features sessions  : {len(if_session_ids):,}')
    rprint(f'  LSTM sequences        : {len(lstm_session_ids):,}')

    if if_session_ids == lstm_session_ids:
        ok('IF features and LSTM sequences cover the same sessions')
    else:
        only_if   = if_session_ids - lstm_session_ids
        only_lstm = lstm_session_ids - if_session_ids
        if only_if:
            warn(f'{len(only_if)} sessions in IF features but not LSTM sequences')
        if only_lstm:
            warn(f'{len(only_lstm)} sessions in LSTM sequences but not IF features')

    # GNN user coverage
    timeline_users = set(timeline['user'].dropna().unique().tolist())
    gnn_users      = set(gnn_nodes[gnn_nodes['node_type'] == 'user']['name'].tolist())
    missing_users  = timeline_users - gnn_users
    if missing_users:
        fail(f'GNN: {len(missing_users)} users from timeline not in GNN nodes')
    else:
        ok(f'All {len(gnn_users):,} timeline users present in GNN nodes')

    # GNN PC coverage
    timeline_pcs = set(timeline['pc'].dropna().unique().tolist())
    gnn_pcs      = set(gnn_nodes[gnn_nodes['node_type'] == 'pc']['name'].tolist())
    missing_pcs  = timeline_pcs - gnn_pcs
    if missing_pcs:
        fail(f'GNN: {len(missing_pcs)} PCs from timeline not in GNN nodes')
    else:
        ok(f'All {len(gnn_pcs):,} timeline PCs present in GNN nodes')

    return True


# ==============================================================================
# MAIN
# ==============================================================================

def main():
    start_time = datetime.now()
    section(f'FEATURE ENGINEERING -- END-TO-END VALIDATION')
    rprint(f'  Started: {start_time.strftime("%Y-%m-%d %H:%M:%S")}')
    rprint(f'  Project: {_project_root}')
    rprint(f'  Data   : {CERT_DATASET_PATH}')

    overall_pass = True

    # ── Phase 1: Master Timeline ──────────────────────────────────────────────
    try:
        run_master_timeline()
    except Exception as e:
        fail(f'Master Timeline pipeline failed: {e}')
        traceback.print_exc()
        overall_pass = False

    # ── Phase 2: Feature Engineering ──────────────────────────────────────────
    artifacts = None
    try:
        artifacts = run_feature_engineering()
    except Exception as e:
        fail(f'Feature Engineering pipeline failed: {e}')
        traceback.print_exc()
        overall_pass = False

    # ── Phase 3: Validation ────────────────────────────────────────────────────
    if artifacts is not None:
        try:
            validate_outputs(artifacts)
        except Exception as e:
            fail(f'Validation failed with unexpected error: {e}')
            traceback.print_exc()
            overall_pass = False

    # ── Final summary ──────────────────────────────────────────────────────────
    end_time = datetime.now()
    elapsed  = end_time - start_time

    section('FINAL SUMMARY')
    rprint(f'  Duration : {elapsed}')

    rprint()
    rprint('  Output files:')
    for name, path in [
        ('master_timeline.parquet',             TIMELINE_FILE),
        ('isolation_forest_features.parquet',   IF_FEATURES_FILE),
        ('lstm_sequences.parquet',               LSTM_SEQ_FILE),
        ('gnn_nodes.parquet',                    GNN_NODES_FILE),
        ('gnn_edges.parquet',                    GNN_EDGES_FILE),
    ]:
        if path.exists():
            size = path.stat().st_size / 1024
            rprint(f'    PASS  {name:<45} {size:>10.1f} KB')
        else:
            rprint(f'    FAIL  {name:<45}  MISSING')
            overall_pass = False

    if issues:
        rprint()
        rprint('  Issues detected:')
        for issue in issues:
            rprint(f'    * {issue}')
        fail_issues = [i for i in issues if i.startswith('FAIL')]
        if fail_issues:
            overall_pass = False

    rprint()
    if overall_pass and not any(i.startswith('FAIL') for i in issues):
        rprint('  OVERALL RESULT: PASS')
    else:
        rprint('  OVERALL RESULT: FAIL')

    return report_lines, issues, overall_pass


if __name__ == '__main__':
    report_lines, issues, overall_pass = main()
    sys.exit(0 if overall_pass else 1)
