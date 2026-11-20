"""
patch_notebook_02.py
====================
Patches notebooks/02_master_timeline.ipynb to fix the pandas 3.0
groupby.apply() breaking change in the session reconstruction cell.
"""
import json
import pathlib

NB_PATH = pathlib.Path(r'C:\insider_threat\notebooks\02_master_timeline.ipynb')

NEW_SOURCE = (
    "log.info('Reconstructing sessions from logon/logoff events ...')\n"
    "\n"
    "logon_logoff = (\n"
    "    timeline[timeline['source_dataset'] == 'logon']\n"
    "    [['user', 'pc', 'timestamp', 'event_type']]\n"
    "    .sort_values(['user', 'pc', 'timestamp'])\n"
    "    .reset_index(drop=True)\n"
    ")\n"
    "\n"
    "# NOTE: pandas 3.0 removed group-key columns from the DataFrame passed to apply().\n"
    "# Use an explicit for-loop so user/pc are captured from the group key tuple.\n"
    "sessions_list = []\n"
    "for (user_val, pc_val), group in logon_logoff.groupby(['user', 'pc'], sort=True):\n"
    "    open_logon = None\n"
    "    for _, row in group.iterrows():\n"
    "        if row['event_type'] == 'logon':\n"
    "            if open_logon is not None:\n"
    "                # Consecutive logon without logoff -- close previous implicitly\n"
    "                sessions_list.append({\n"
    "                    'user': user_val, 'pc': pc_val,\n"
    "                    'session_start': open_logon, 'session_end': row['timestamp'],\n"
    "                    'session_id': str(uuid.uuid4()),\n"
    "                })\n"
    "            open_logon = row['timestamp']\n"
    "        elif row['event_type'] == 'logoff':\n"
    "            if open_logon is not None:\n"
    "                sessions_list.append({\n"
    "                    'user': user_val, 'pc': pc_val,\n"
    "                    'session_start': open_logon, 'session_end': row['timestamp'],\n"
    "                    'session_id': str(uuid.uuid4()),\n"
    "                })\n"
    "                open_logon = None\n"
    "    # Handle trailing open session with no matching logoff\n"
    "    if open_logon is not None:\n"
    "        sessions_list.append({\n"
    "            'user': user_val, 'pc': pc_val,\n"
    "            'session_start': open_logon, 'session_end': pd.NaT,\n"
    "            'session_id': str(uuid.uuid4()),\n"
    "        })\n"
    "\n"
    "sessions = pd.DataFrame(sessions_list).reset_index(drop=True)\n"
    "del logon_logoff\n"
    "\n"
    "log.info(f'  Sessions reconstructed: {len(sessions):,}')\n"
    "log.info(f'  Unique users          : {sessions[\"user\"].nunique():,}')\n"
    "log.info(f'  Open sessions (NaT)   : {sessions[\"session_end\"].isna().sum():,}')\n"
    "sessions.head(5)"
)

nb = json.loads(NB_PATH.read_text(encoding='utf-8'))

patched = False
for cell in nb['cells']:
    if cell['cell_type'] == 'code':
        src = ''.join(cell['source'])
        if '_reconstruct_sessions' in src and 'apply(_reconstruct_sessions)' in src:
            cell['source'] = [NEW_SOURCE]
            patched = True
            print('Found and patched the session reconstruction cell.')
            break

if patched:
    NB_PATH.write_text(json.dumps(nb, indent=1, ensure_ascii=False), encoding='utf-8')
    print(f'Notebook saved: {NB_PATH}')
else:
    print('ERROR: Target cell not found - notebook may already be patched or structure changed.')
