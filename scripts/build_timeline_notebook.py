import json, pathlib, sys

PROJECT_ROOT = pathlib.Path(r"c:\insider_threat")
OUTPUT = PROJECT_ROOT / "notebooks" / "02_master_timeline.ipynb"

def md(*lines):
    return {"cell_type":"markdown","metadata":{},"source":["\n".join(lines)]}

def code(*lines):
    return {"cell_type":"code","execution_count":None,"metadata":{},"outputs":[],"source":["\n".join(lines)]}

cells = []

# ---- title ----
cells.append(md(
"# Master Timeline — Preprocessing Pipeline",
"",
"**Notebook:** `02_master_timeline.ipynb`  ",
"**Purpose:** Merge all CERT event CSVs into a single chronologically-sorted Master Timeline and save as Parquet.  ",
"**Design reference:** `docs/MASTER_TIMELINE_DESIGN.md`  ",
"**Depends on:** `01_dataset_analysis.ipynb` (structural understanding only)",
"",
"> This notebook does **NOT** train any models or engineer ML features.",
"",
"### Pipeline steps",
"1. Configuration & imports",
"2. Load raw CSVs (chunked for `email.csv`)",
"3. Parse timestamps",
"4. Map each dataset to the unified event schema",
"5. Concatenate all events",
"6. Join psychometric dimension",
"7. Compute derived fields",
"8. Sort by `(user, timestamp)`",
"9. Save to `datasets/processed/master_timeline.parquet`",
"10. Summary statistics",
))

# ---- section 1 config ----
cells.append(md("---","## 1. Configuration"))
cells.append(code(
"import os, pathlib, logging",
"from dotenv import load_dotenv",
"",
"_notebook_dir = pathlib.Path(os.path.abspath(''))",
"_project_root = _notebook_dir.parent",
"_env_path = _project_root / '.env'",
"",
"if _env_path.exists():",
"    load_dotenv(dotenv_path=_env_path, override=False)",
"    print(f'Loaded .env from: {_env_path}')",
"else:",
"    print(f'.env not found at {_env_path}')",
"",
"CERT_DATASET_PATH = pathlib.Path(os.environ.get('CERT_DATASET_PATH', r'C:\\datas'))",
"OUTPUT_DIR  = _project_root / 'datasets' / 'processed'",
"OUTPUT_FILE = OUTPUT_DIR / 'master_timeline.parquet'",
"OUTPUT_DIR.mkdir(parents=True, exist_ok=True)",
"",
"print(f'CERT_DATASET_PATH : {CERT_DATASET_PATH}')",
"print(f'Output file       : {OUTPUT_FILE}')",
"",
"if not CERT_DATASET_PATH.exists():",
"    raise FileNotFoundError(f'Dataset directory not found: {CERT_DATASET_PATH}')",
))

cells.append(code(
"# Configurable constants — see MASTER_TIMELINE_DESIGN.md §7",
"BUSINESS_HOURS_START: int = 7    # 07:00 inclusive",
"BUSINESS_HOURS_END:   int = 19   # 19:00 exclusive",
"EMAIL_CHUNK_SIZE:     int = 200_000",
"CONTENT_SNIPPET_CHARS: int = 256",
"TIMESTAMP_FORMAT: str = '%m/%d/%Y %H:%M:%S'",
"",
"print(f'Business hours  : {BUSINESS_HOURS_START:02d}:00 – {BUSINESS_HOURS_END:02d}:00')",
"print(f'Email chunk size: {EMAIL_CHUNK_SIZE:,} rows')",
))

# ---- section 2 imports ----
cells.append(md("---","## 2. Imports"))
cells.append(code(
"import json, uuid, warnings",
"import pandas as pd",
"import numpy as np",
"from IPython.display import display, Markdown",
"",
"warnings.filterwarnings('ignore', category=pd.errors.DtypeWarning)",
"pd.set_option('display.max_columns', None)",
"pd.set_option('display.max_colwidth', 80)",
"",
"logging.basicConfig(level=logging.INFO,",
"    format='%(asctime)s [%(levelname)s] %(message)s', datefmt='%H:%M:%S')",
"log = logging.getLogger('master_timeline')",
"",
"print(f'pandas {pd.__version__}  numpy {np.__version__}')",
))

# ---- section 3 helpers ----
cells.append(md("---","## 3. Helper utilities"))
cells.append(code(
"FILE_MAGIC_MAP = {",
"    'D0-CF-11-E0-A1-B1-1A-E1': 'doc',",
"    '25-50-44-46-2D':           'pdf',",
"    'FF-D8':                    'jpg',",
"    '5A-44-4F-39':              'zip',",
"}",
"",
"def parse_dates(df, col='date'):",
"    return pd.to_datetime(df[col], format=TIMESTAMP_FORMAT, errors='coerce')",
"",
"def file_size_mb(path):",
"    return f'{path.stat().st_size / 1024**2:.1f} MB'",
"",
"print('Helpers defined.')",
))

# ---- section 4.1 logon ----
cells.append(md("---","## 4. Load and map raw CSVs"))
cells.append(md("### 4.1 `logon.csv`","","Records `Logon` / `Logoff` session lifecycle events."))
cells.append(code(
"log.info('Loading logon.csv ...')",
"logon_path = CERT_DATASET_PATH / 'logon.csv'",
"print(f'  File size: {file_size_mb(logon_path)}')",
"",
"logon_raw = pd.read_csv(logon_path, dtype=str)",
"log.info(f'  Loaded {len(logon_raw):,} rows')",
"",
"LOGON_ACTIVITY_MAP = {'Logon': 'logon', 'Logoff': 'logoff'}",
"",
"logon_events = pd.DataFrame({",
"    'event_id':       logon_raw['id'],",
"    'timestamp':      parse_dates(logon_raw),",
"    'user':           logon_raw['user'],",
"    'pc':             logon_raw['pc'],",
"    'source_dataset': 'logon',",
"    'event_type':     logon_raw['activity'].map(LOGON_ACTIVITY_MAP)",
"                          .fillna(logon_raw['activity'].str.lower()),",
"    'event_details':  logon_raw['activity'].apply(",
"        lambda a: json.dumps({'activity': a})",
"    ),",
"})",
"",
"del logon_raw",
"log.info(f'  logon_events shape: {logon_events.shape}')",
"logon_events.head(3)",
))

# ---- section 4.2 device ----
cells.append(md("### 4.2 `device.csv`","","Records USB / removable device `Connect` / `Disconnect` events."))
cells.append(code(
"log.info('Loading device.csv ...')",
"device_path = CERT_DATASET_PATH / 'device.csv'",
"print(f'  File size: {file_size_mb(device_path)}')",
"",
"device_raw = pd.read_csv(device_path, dtype=str)",
"log.info(f'  Loaded {len(device_raw):,} rows')",
"",
"DEVICE_ACTIVITY_MAP = {'Connect': 'device_connect', 'Disconnect': 'device_disconnect'}",
"",
"device_events = pd.DataFrame({",
"    'event_id':       device_raw['id'],",
"    'timestamp':      parse_dates(device_raw),",
"    'user':           device_raw['user'],",
"    'pc':             device_raw['pc'],",
"    'source_dataset': 'device',",
"    'event_type':     device_raw['activity'].map(DEVICE_ACTIVITY_MAP)",
"                          .fillna(device_raw['activity'].str.lower()),",
"    'event_details':  device_raw['activity'].apply(",
"        lambda a: json.dumps({'activity': a})",
"    ),",
"})",
"",
"del device_raw",
"log.info(f'  device_events shape: {device_events.shape}')",
"device_events.head(3)",
))

# ---- section 4.3 file ----
cells.append(md("### 4.3 `file.csv`","","Records file access / copy operations. The `content` column begins with hex magic bytes."))
cells.append(code(
"log.info('Loading file.csv ...')",
"file_path = CERT_DATASET_PATH / 'file.csv'",
"print(f'  File size: {file_size_mb(file_path)}')",
"",
"file_raw = pd.read_csv(file_path, dtype=str)",
"log.info(f'  Loaded {len(file_raw):,} rows')",
"",
"# Pre-compute derived columns (vectorised for performance)",
"_magic_hex = file_raw['content'].str.split(' ', n=1).str[0].fillna('')",
"_ext       = file_raw['filename'].str.extract(r'(\\.\\w+)$', expand=False).fillna('')",
"_ftype     = _magic_hex.map(FILE_MAGIC_MAP).fillna('unknown')",
"_snip      = file_raw['content'].str[:CONTENT_SNIPPET_CHARS]",
"",
"def _build_file_details(t):",
"    fn, ext, magic, ftype, snip = t",
"    return json.dumps({",
"        'filename':           fn,",
"        'file_extension':     ext,",
"        'file_magic_hex':     magic,",
"        'inferred_file_type': ftype,",
"        'content_snippet':    snip,",
"    })",
"",
"file_events = pd.DataFrame({",
"    'event_id':       file_raw['id'],",
"    'timestamp':      parse_dates(file_raw),",
"    'user':           file_raw['user'],",
"    'pc':             file_raw['pc'],",
"    'source_dataset': 'file',",
"    'event_type':     'file_access',",
"    'event_details':  list(map(_build_file_details,",
"                              zip(file_raw['filename'], _ext, _magic_hex, _ftype, _snip))),",
"})",
"",
"del file_raw, _magic_hex, _ext, _ftype, _snip",
"log.info(f'  file_events shape: {file_events.shape}')",
"file_events.head(3)",
))

# ---- section 4.4 email (chunked) ----
cells.append(md(
"### 4.4 `email.csv` — chunked loading",
"",
"`email.csv` is 1.27 GB on disk. It is read in chunks of `EMAIL_CHUNK_SIZE` rows to",
"avoid OOM errors on systems with limited RAM.",
))
cells.append(code(
"log.info('Loading email.csv in chunks ...')",
"email_path = CERT_DATASET_PATH / 'email.csv'",
"print(f'  File size : {file_size_mb(email_path)}')",
"print(f'  Chunk size: {EMAIL_CHUNK_SIZE:,} rows')",
"",
"",
"def _build_email_details(row):",
"    return json.dumps({",
"        'to':              row['to']          if pd.notna(row.get('to'))          else None,",
"        'cc':              row['cc']          if pd.notna(row.get('cc'))          else None,",
"        'bcc':             row['bcc']         if pd.notna(row.get('bcc'))         else None,",
"        'from_addr':       row['from']        if pd.notna(row.get('from'))        else None,",
"        'size_bytes':      int(row['size'])   if pd.notna(row.get('size'))        else None,",
"        'attachments':     int(row['attachments']) if pd.notna(row.get('attachments')) else None,",
"        'content_snippet': row['content'][:CONTENT_SNIPPET_CHARS]",
"                           if isinstance(row.get('content'), str) else None,",
"    })",
"",
"",
"def _map_email_chunk(chunk):",
"    return pd.DataFrame({",
"        'event_id':       chunk['id'],",
"        'timestamp':      parse_dates(chunk),",
"        'user':           chunk['user'],",
"        'pc':             chunk['pc'],",
"        'source_dataset': 'email',",
"        'event_type':     'email_sent',",
"        'event_details':  chunk.apply(_build_email_details, axis=1),",
"    })",
"",
"",
"email_chunks = []",
"total_email_rows = 0",
"",
"with pd.read_csv(",
"    email_path,",
"    dtype={'size': 'Int64', 'attachments': 'Int64'},",
"    chunksize=EMAIL_CHUNK_SIZE,",
") as reader:",
"    for i, chunk in enumerate(reader):",
"        mapped = _map_email_chunk(chunk)",
"        email_chunks.append(mapped)",
"        total_email_rows += len(mapped)",
"        log.info(f'  Chunk {i+1:>3}: {len(chunk):,} rows  (cumulative: {total_email_rows:,})')",
"        del chunk, mapped",
"",
"email_events = pd.concat(email_chunks, ignore_index=True)",
"del email_chunks",
"log.info(f'  email_events shape: {email_events.shape}')",
"email_events.head(3)",
))

# ---- section 4.5 psychometric ----
cells.append(md("### 4.5 `psychometric.csv` — static dimension","","Not an event source. Loaded once and joined after concatenation."))
cells.append(code(
"log.info('Loading psychometric.csv ...')",
"psych_path = CERT_DATASET_PATH / 'psychometric.csv'",
"",
"psych_raw = pd.read_csv(psych_path)",
"log.info(f'  Loaded {len(psych_raw):,} rows')",
"",
"# Rename to match unified schema (note: psychometric uses user_id, not user)",
"# See MASTER_TIMELINE_DESIGN.md §3.5",
"psychometric = psych_raw[['user_id','O','C','E','A','N']].rename(columns={",
"    'user_id': 'user',",
"    'O': 'psych_openness',",
"    'C': 'psych_conscientiousness',",
"    'E': 'psych_extraversion',",
"    'A': 'psych_agreeableness',",
"    'N': 'psych_neuroticism',",
"}).copy()",
"",
"del psych_raw",
"print(f'  Unique users: {psychometric[\"user\"].nunique():,}')",
"psychometric.head(3)",
))

# ---- section 5: concatenate ----
cells.append(md("---","## 5. Concatenate all event datasets"))
cells.append(code(
"log.info('Concatenating all event DataFrames ...')",
"",
"for src, df in [('logon', logon_events), ('device', device_events),",
"                ('file', file_events), ('email', email_events)]:",
"    print(f'  {src:>8}: {len(df):>12,} events')",
"",
"timeline = pd.concat(",
"    [logon_events, device_events, file_events, email_events],",
"    ignore_index=True,",
")",
"del logon_events, device_events, file_events, email_events",
"",
"total = len(timeline)",
"print(f'\\n  Total events (pre-join): {total:,}')",
"print(f'  Memory: {timeline.memory_usage(deep=True).sum() / 1024**2:.1f} MB')",
))

# ---- section 6: join psychometric ----
cells.append(md("---","## 6. Join psychometric dimension","","Left-join on `event.user == psychometric.user_id` (normalised to `user` above)."))
cells.append(code(
"log.info('Joining psychometric dimension ...')",
"",
"timeline = timeline.merge(psychometric, on='user', how='left')",
"",
"assert len(timeline) == total, f'Row count changed after join: {total} -> {len(timeline)}'",
"",
"psych_cols = ['psych_openness','psych_conscientiousness',",
"              'psych_extraversion','psych_agreeableness','psych_neuroticism']",
"null_psych = timeline[psych_cols].isnull().any(axis=1).sum()",
"print(f'  Events with missing psychometric data: {null_psych:,}')",
"print(f'  Post-join shape: {timeline.shape}')",
))

# ---- section 7: derived fields ----
cells.append(md("---","## 7. Compute derived fields","","Structural timeline fields only — no ML features."))
cells.append(md("### 7.1 Temporal flags"))
cells.append(code(
"log.info('Computing temporal derived fields ...')",
"",
"timeline['hour_of_day']    = timeline['timestamp'].dt.hour.astype('Int8')",
"timeline['day_of_week']    = timeline['timestamp'].dt.dayofweek.astype('Int8')",
"timeline['is_after_hours'] = (",
"    (timeline['hour_of_day'] < BUSINESS_HOURS_START) |",
"    (timeline['hour_of_day'] >= BUSINESS_HOURS_END)",
")",
"timeline['is_weekend'] = timeline['day_of_week'] >= 5",
"",
"print(f'  After-hours events: {timeline[\"is_after_hours\"].sum():,}  '",
"      f'({100 * timeline[\"is_after_hours\"].mean():.1f}%)')",
"print(f'  Weekend events    : {timeline[\"is_weekend\"].sum():,}  '",
"      f'({100 * timeline[\"is_weekend\"].mean():.1f}%)')",
))

cells.append(md(
"### 7.2 Session ID assignment",
"",
"A session is a `(user, pc)` Logon → Logoff window from `logon.csv`.  ",
"All events within the window inherit the `session_id`. Events outside all windows get `None`.",
))
cells.append(code(
"log.info('Reconstructing sessions from logon/logoff events ...')",
"",
"logon_logoff = (",
"    timeline[timeline['source_dataset'] == 'logon']",
"    [['user', 'pc', 'timestamp', 'event_type']]",
"    .sort_values(['user', 'pc', 'timestamp'])",
"    .reset_index(drop=True)",
")",
"",
"",
"def _reconstruct_sessions(group):",
"    '''Pair logon->logoff rows for one (user, pc) group.'''",
"    sessions, open_logon = [], None",
"    for _, row in group.iterrows():",
"        if row['event_type'] == 'logon':",
"            if open_logon is not None:",
"                # Consecutive logon without logoff — close previous implicitly",
"                sessions.append({'user': row['user'], 'pc': row['pc'],",
"                    'session_start': open_logon, 'session_end': row['timestamp'],",
"                    'session_id': str(uuid.uuid4())})",
"            open_logon = row['timestamp']",
"        elif row['event_type'] == 'logoff':",
"            if open_logon is not None:",
"                sessions.append({'user': row['user'], 'pc': row['pc'],",
"                    'session_start': open_logon, 'session_end': row['timestamp'],",
"                    'session_id': str(uuid.uuid4())})",
"                open_logon = None",
"    # Handle trailing open session with no matching logoff",
"    if open_logon is not None:",
"        sessions.append({'user': group.iloc[0]['user'], 'pc': group.iloc[0]['pc'],",
"            'session_start': open_logon, 'session_end': pd.NaT,",
"            'session_id': str(uuid.uuid4())})",
"    return pd.DataFrame(sessions)",
"",
"",
"sessions = (",
"    logon_logoff.groupby(['user', 'pc'], group_keys=False)",
"    .apply(_reconstruct_sessions)",
"    .reset_index(drop=True)",
")",
"del logon_logoff",
"",
"log.info(f'  Sessions reconstructed: {len(sessions):,}')",
"log.info(f'  Unique users          : {sessions[\"user\"].nunique():,}')",
"log.info(f'  Open sessions (NaT)   : {sessions[\"session_end\"].isna().sum():,}')",
"sessions.head(5)",
))

cells.append(code(
"log.info('Assigning session_id via merge_asof ...')",
"",
"# merge_asof requires both DataFrames sorted by the merge key",
"timeline_sorted = timeline.sort_values('timestamp').reset_index(drop=True)",
"sessions_sorted = sessions.sort_values('session_start').reset_index(drop=True)",
"",
"# Backward merge: find most recent session_start <= event timestamp per (user, pc)",
"timeline_with_sid = pd.merge_asof(",
"    timeline_sorted,",
"    sessions_sorted[['user','pc','session_start','session_end','session_id']],",
"    left_on='timestamp',",
"    right_on='session_start',",
"    by=['user', 'pc'],",
"    direction='backward',",
")",
"del timeline_sorted, sessions_sorted",
"",
"# Nullify session_id for events that fall after their matched session_end",
"beyond_end = (",
"    timeline_with_sid['session_end'].notna() &",
"    (timeline_with_sid['timestamp'] > timeline_with_sid['session_end'])",
")",
"timeline_with_sid.loc[beyond_end, 'session_id']    = None",
"timeline_with_sid.loc[beyond_end, 'session_start'] = pd.NaT",
"timeline_with_sid.loc[beyond_end, 'session_end']   = pd.NaT",
"",
"timeline_with_sid['within_session'] = timeline_with_sid['session_id'].notna()",
"",
"n_in  = timeline_with_sid['within_session'].sum()",
"n_out = (~timeline_with_sid['within_session']).sum()",
"print(f'  Events within a session : {n_in:,}  ({100*n_in/len(timeline_with_sid):.1f}%)')",
"print(f'  Events outside sessions : {n_out:,}  ({100*n_out/len(timeline_with_sid):.1f}%)')",
"",
"timeline = timeline_with_sid.drop(columns=['session_start','session_end'])",
"del timeline_with_sid",
"log.info(f'  Shape after session assignment: {timeline.shape}')",
))

# ---- section 8: sort ----
cells.append(md("---","## 8. Sort by `(user, timestamp)`","","Per `MASTER_TIMELINE_DESIGN.md §5`. Sort is baked into the output file."))
cells.append(code(
"log.info('Sorting by (user, timestamp) ...')",
"",
"FINAL_COLUMNS = [",
"    'event_id', 'timestamp', 'user', 'pc',",
"    'source_dataset', 'event_type', 'event_details',",
"    'psych_openness', 'psych_conscientiousness', 'psych_extraversion',",
"    'psych_agreeableness', 'psych_neuroticism',",
"    'session_id', 'is_after_hours', 'is_weekend', 'day_of_week', 'hour_of_day', 'within_session',",
"]",
"",
"timeline = (",
"    timeline",
"    .sort_values(['user', 'timestamp'], ascending=[True, True])",
"    .reset_index(drop=True)",
"    [FINAL_COLUMNS]",
")",
"",
"log.info(f'  Final timeline shape: {timeline.shape}')",
"print(f'  {len(FINAL_COLUMNS)} columns: {FINAL_COLUMNS}')",
))

# ---- section 9: save ----
cells.append(md("---","## 9. Save to Parquet"))
cells.append(code(
"log.info(f'Saving to {OUTPUT_FILE} ...')",
"",
"timeline.to_parquet(OUTPUT_FILE, index=False, compression='snappy', engine='pyarrow')",
"",
"output_size_mb = OUTPUT_FILE.stat().st_size / 1024**2",
"print(f'\\nSaved: {OUTPUT_FILE}')",
"print(f'On-disk size: {output_size_mb:.1f} MB')",
))

# ---- section 10: summary ----
cells.append(md("---","## 10. Summary statistics"))

cells.append(code(
"display(Markdown('### 10.1 Total events and unique users'))",
"",
"total_events = len(timeline)",
"unique_users = timeline['user'].nunique()",
"unique_pcs   = timeline['pc'].nunique()",
"time_min     = timeline['timestamp'].min()",
"time_max     = timeline['timestamp'].max()",
"time_span    = time_max - time_min",
"",
"print(f'  Total events    : {total_events:>12,}')",
"print(f'  Unique users    : {unique_users:>12,}')",
"print(f'  Unique PCs      : {unique_pcs:>12,}')",
"print(f'  Earliest event  : {time_min}')",
"print(f'  Latest event    : {time_max}')",
"print(f'  Time span       : {time_span.days} days ({time_span.days / 30:.1f} months)')",
))

cells.append(code(
"display(Markdown('### 10.2 Event type counts'))",
"",
"event_type_counts = (",
"    timeline.groupby(['source_dataset', 'event_type'])",
"    .size().reset_index(name='count')",
"    .sort_values('count', ascending=False).reset_index(drop=True)",
")",
"event_type_counts['% of total'] = (event_type_counts['count'] / total_events * 100).round(2)",
"display(event_type_counts)",
))

cells.append(code(
"display(Markdown('### 10.3 First 20 rows'))",
"",
"preview = timeline.head(20).copy()",
"preview['event_details'] = preview['event_details'].str[:60] + '...'",
"display(preview[['event_id','timestamp','user','pc',",
"    'source_dataset','event_type','event_details',",
"    'is_after_hours','is_weekend','within_session','session_id']])",
))

cells.append(code(
"display(Markdown('### 10.4 Memory usage'))",
"",
"mem = (",
"    timeline.memory_usage(deep=True).drop('Index')",
"    .sort_values(ascending=False).rename('bytes').to_frame()",
")",
"mem['MB']  = (mem['bytes'] / 1024**2).round(1)",
"mem['pct'] = (mem['bytes'] / mem['bytes'].sum() * 100).round(1)",
"total_mem_mb = mem['MB'].sum()",
"print(f'  Total in-memory: {total_mem_mb:.0f} MB')",
"display(mem)",
))

cells.append(code(
"display(Markdown('### 10.5 Session statistics'))",
"",
"print(f'  Sessions reconstructed  : {len(sessions):,}')",
"print(f'  Open sessions (NaT end) : {sessions[\"session_end\"].isna().sum():,}')",
"print(f'  Users with sessions     : {sessions[\"user\"].nunique():,}')",
"print(f'  Events within session   : {timeline[\"within_session\"].sum():,}  '",
"      f'({100*timeline[\"within_session\"].mean():.1f}%)')",
"print(f'  Events outside sessions : {(~timeline[\"within_session\"]).sum():,}  '",
"      f'({100*(~timeline[\"within_session\"]).mean():.1f}%)')",
))

cells.append(code(
"display(Markdown('### 10.6 Output location and schema'))",
"",
"output_size_bytes = OUTPUT_FILE.stat().st_size",
"print(f'  {OUTPUT_FILE.resolve()}')",
"print(f'  File size : {output_size_bytes/1024**2:.1f} MB')",
"print(f'  In-memory : {total_mem_mb:.0f} MB')",
"print(f'  Rows      : {total_events:,}')",
"print(f'  Columns   : {len(timeline.columns)}')",
"print()",
"print('Schema:')",
"for col, dtype in timeline.dtypes.items():",
"    null_pct = timeline[col].isna().mean() * 100",
"    print(f'  {col:<30} {str(dtype):<20} nulls: {null_pct:.1f}%')",
))

cells.append(code(
"display(Markdown('### 10.7 Parquet round-trip verification'))",
"",
"verify = pd.read_parquet(OUTPUT_FILE, engine='pyarrow',",
"                         columns=['event_id','user','timestamp'])",
"assert len(verify) == total_events, (",
"    f'Row count mismatch: expected {total_events:,}, got {len(verify):,}'",
")",
"print(f'Parquet round-trip verified: {len(verify):,} rows loaded correctly.')",
"del verify",
"",
"print()",
"print('=' * 60)",
"print('  MASTER TIMELINE PIPELINE COMPLETE')",
"print('=' * 60)",
"print(f'  Total events : {total_events:,}')",
"print(f'  Unique users : {unique_users:,}')",
"print(f'  Output       : {OUTPUT_FILE.resolve()}')",
"print(f'  On-disk size : {output_size_bytes/1024**2:.1f} MB')",
"print('=' * 60)",
))

notebook = {
    "nbformat": 4,
    "nbformat_minor": 5,
    "metadata": {
        "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
        "language_info": {"name": "python", "version": "3.11.0"},
    },
    "cells": cells,
}

OUTPUT.write_text(json.dumps(notebook, indent=1, ensure_ascii=False), encoding="utf-8")
print(f"Written: {OUTPUT}  ({OUTPUT.stat().st_size/1024:.1f} KB, {len(cells)} cells)")
