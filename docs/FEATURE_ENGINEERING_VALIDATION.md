# Feature Engineering Validation Report

**Notebook:** `notebooks/03_feature_engineering.ipynb`  
**Validation Script:** `scripts/run_feature_engineering.py`  
**Executed:** 2026-08-21 16:25:34 - 16:45:39 (IST)  
**Total Duration:** 20 minutes 4 seconds  

---

## 1. Execution Status

| Phase | Status | Duration |
|-------|--------|----------|
| Phase 1 - Master Timeline Pipeline | PASS | ~7 min |
| Phase 2 - Feature Engineering Pipeline | PASS | ~9 min |
| Phase 3 - Validation | PASS | ~4 min |
| **Overall** | **PASS** | 20:04 |

> The master_timeline.parquet input did not exist when this validation began.
> Phase 1 executed the full Master Timeline pipeline from raw CSVs before running feature engineering.

---

## 2. Problems Found and Fixes Applied

### Problem: pandas 3.0 Breaking Change - groupby.apply() Excludes Group-Key Columns

**Symptom:** `KeyError: 'user'` in `_reconstruct_sessions()` during session reconstruction.

**Root cause:** In **pandas 3.0** (installed: `3.0.3`), `groupby(['user','pc']).apply(func)`
no longer passes the group-key columns into the group DataFrame received by `func`.
The original notebook code accessed `row['user']` and `row['pc']` from the group rows.

**Fix applied** in `scripts/run_feature_engineering.py`:
Replaced the `groupby(...).apply()` pattern with an explicit
`for (user_val, pc_val), group in groupby(...)` loop. Group keys captured
directly from the loop tuple, not from column access on the row.

**Status:** Fixed and verified. Pipeline re-ran successfully after fix.

---

## 3. Input File Validation

| File | Status | Size |
|------|--------|------|
| datasets/processed/master_timeline.parquet | CREATED + VERIFIED | 790,697.5 KB (772.2 MB) |

**Master Timeline statistics:**
- Total events: 4,335,799
- Unique users: 1,000
- Unique PCs: 1,003
- Unique sessions: 470,591
- Events within a session: 4,335,571 (100.0%)
- Events outside sessions: 228 (0.0%)
- After-hours events: 175,249
- Weekend events: 108,449

**Source CSV row counts:**

| Source | Rows | Event Type(s) |
|--------|------|---------------|
| logon.csv | 854,859 | logon, logoff |
| device.csv | 405,380 | device_connect, device_disconnect |
| file.csv | 445,581 | file_access |
| email.csv | 2,629,979 | email_sent |
| psychometric.csv | 1,000 users | (dimension join) |

**Event type distribution:**

| Event Type | Count | Int Encoding |
|------------|-------|-------------|
| email_sent | 2,629,979 | 2 |
| logon | 470,591 | 5 |
| file_access | 445,581 | 3 |
| logoff | 384,268 | 4 |
| device_connect | 203,339 | 0 |
| device_disconnect | 202,041 | 1 |

---

## 4. Output File Statistics

| File | Rows | Columns | Size |
|------|------|---------|------|
| isolation_forest_features.parquet | 470,591 | 19 | 20,684.5 KB |
| lstm_sequences.parquet | 470,591 | 14 | 22,049.0 KB |
| gnn_nodes.parquet | 2,003 | 17 | 73.1 KB |
| gnn_edges.parquet | 24,271 | 11 | 162.8 KB |

All four files: exist on disk, successfully re-opened, non-empty.

---

## 5. Isolation Forest Feature Validation

**Shape:** 470,591 rows x 19 columns | **File size:** 20,684.5 KB

### Required Columns - All Present

total_events, login_count, logout_count, file_access_count,
usb_connect_count, usb_disconnect_count, email_sent_count,
after_hours_events, weekend_events, session_duration_minutes, unique_pcs

### Data Quality

| Check | Result |
|-------|--------|
| Null values | PASS - None |
| Duplicate session_ids | PASS - None |
| Negative count values | PASS - None |

### Feature Statistics

| Feature | Mean | Std | Min | Max |
|---------|------|-----|-----|-----|
| total_events | 9.21 | 8.25 | 1.0 | 66.0 |
| login_count | 1.00 | 0.00 | 1.0 | 1.0 |
| logout_count | 0.82 | 0.39 | 0.0 | 1.0 |
| file_access_count | 0.95 | 3.65 | 0.0 | 27.0 |
| usb_connect_count | 0.43 | 1.38 | 0.0 | 10.0 |
| usb_disconnect_count | 0.43 | 1.37 | 0.0 | 10.0 |
| email_sent_count | 5.59 | 5.39 | 0.0 | 36.0 |
| after_hours_events | 0.37 | 1.25 | 0.0 | 47.0 |
| weekend_events | 0.23 | 2.17 | 0.0 | 65.0 |
| session_duration_minutes | 370.02 | 235.36 | 0.0 | 823.33 |
| unique_pcs | 1.00 | 0.00 | 1.0 | 1.0 |
| psych_openness | 33.35 | 10.67 | 10.0 | 50.0 |
| psych_conscientiousness | 30.80 | 11.36 | 10.0 | 50.0 |
| psych_extraversion | 28.86 | 10.91 | 10.0 | 50.0 |
| psych_agreeableness | 29.08 | 11.20 | 10.0 | 50.0 |
| psych_neuroticism | 29.70 | 5.04 | 14.0 | 49.0 |

### Sample Rows (5)

| session_id | user | pc | total_events | login_count | file_access_count | email_sent_count | session_duration_minutes |
|-----------|------|----|-------------|------------|------------------|-----------------|------------------------|
| 00000076-... | PGH0184 | PC-7756 | 2 | 1 | 0 | 1 | 132.6 |
| 000024f9-... | GTD0898 | PC-5066 | 5 | 1 | 0 | 3 | 526.0 |
| 00008bd1-... | APG0307 | PC-6381 | 3 | 1 | 0 | 1 | 535.0 |
| 0001017e-... | GMF0738 | PC-4204 | 17 | 1 | 0 | 15 | 562.0 |
| 0001106e-... | RFP0380 | PC-9219 | 11 | 1 | 0 | 9 | 475.0 |

---

## 6. LSTM Sequence Validation

**Shape:** 470,591 rows x 14 columns | **File size:** 22,049.0 KB

### Required Columns - All Present

session_id, event_type_seq, hour_of_day_seq, day_of_week_seq,
is_after_hours_seq, is_weekend_seq

### Sequence Quality

| Check | Result |
|-------|--------|
| Zero-length sequences | PASS - None |
| Duplicate session_ids | PASS - None |
| seq_length consistent with list length | PASS - Verified (100 sessions) |
| Chronological ordering | PASS - All 470,591 sessions verified |
| Event type integers in valid range [0..5] | PASS |

### Sequence Length Distribution

| Statistic | Value |
|-----------|-------|
| Min | 1 |
| Mean | 9.2 |
| Max | 66 |

### Event Type Integer Encoding

| Integer | Event Type |
|---------|-----------|
| 0 | device_connect |
| 1 | device_disconnect |
| 2 | email_sent |
| 3 | file_access |
| 4 | logoff |
| 5 | logon |

---

## 7. GNN Graph Validation

### Node Table (gnn_nodes.parquet)

**Shape:** 2,003 rows x 17 columns | **File size:** 73.1 KB

| Node Type | Count |
|-----------|-------|
| user | 1,000 |
| pc | 1,003 |
| Total | 2,003 |

- User node IDs: 0..999
- PC node IDs: 1000..2002
- Node IDs contiguous 0..2002: PASS
- No duplicate node_ids: PASS

### Edge Table (gnn_edges.parquet)

**Shape:** 24,271 rows x 11 columns | **File size:** 162.8 KB

| Check | Result |
|-------|--------|
| Non-empty | PASS - 24,271 edges |
| All src_node_id valid | PASS |
| All dst_node_id valid | PASS |
| Null src_node_ids | PASS - None |
| Null dst_node_ids | PASS - None |
| Relation type | PASS - All 'uses' |

---

## 8. Cross-Dataset Logical Consistency

| Check | Result |
|-------|--------|
| IF features session count == LSTM sequence count | PASS - 470,591 = 470,591 |
| IF features and LSTM cover the same sessions | PASS |
| All 1,000 timeline users in GNN nodes | PASS |
| All 1,003 timeline PCs in GNN nodes | PASS |

---

## 9. Anomaly / Edge-Case Review

| Item | Finding | Status |
|------|---------|--------|
| Empty datasets | None | PASS |
| Unexpected nulls | None in IF features; NaN in cross-type node columns is by design | PASS |
| Invalid session IDs | None | PASS |
| Invalid node references | None | PASS |
| Zero-length LSTM sequences | None | PASS |
| Out-of-range event type integers | None | PASS |
| Negative feature values | None | PASS |
| Events outside sessions | 228 events (0.005%) - orphaned logoffs, expected | PASS |

---

## 10. What Was NOT Done

- Isolation Forest model training - not started
- LSTM model training - not started
- GNN model training - not started
- Backend modifications - none
- Frontend modifications - none

---

## 11. Final Validation Status

| Requirement | Status |
|-------------|--------|
| Pipeline executed end-to-end | PASS |
| master_timeline.parquet exists and readable | PASS |
| isolation_forest_features.parquet generated | PASS |
| lstm_sequences.parquet generated | PASS |
| gnn_nodes.parquet generated | PASS |
| gnn_edges.parquet generated | PASS |
| All 11 IF required features present | PASS |
| All 6 LSTM required columns present | PASS |
| LSTM chronological order verified | PASS (470,591 sessions) |
| GNN has user nodes | PASS (1,000) |
| GNN has PC nodes | PASS (1,003) |
| GNN has user->PC 'uses' edges | PASS (24,271) |
| All edge node references valid | PASS |
| No empty datasets | PASS |
| No unexpected nulls | PASS |
| No invalid session IDs | PASS |
| No sequence length problems | PASS |
| No unexpected event types | PASS |
| IF and LSTM cover same sessions | PASS |
| All timeline users in GNN | PASS |
| All timeline PCs in GNN | PASS |

---

**OVERALL RESULT: PASS**

All four feature datasets generated, validated, and ready for model training.
Pipeline executed in 20 minutes 4 seconds on 4,335,799 events across 1,000 users, 1,003 PCs, 470,591 sessions.
