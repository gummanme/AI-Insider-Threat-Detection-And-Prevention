# Master Timeline - Preprocessing Pipeline Design

> **Status:** Design only - no implementation code.
> **Depends on:** [DATASET_ANALYSIS.md](./DATASET_ANALYSIS.md), [DATASET_RELATIONSHIPS.md](./DATASET_RELATIONSHIPS.md)
> **Next artefact:** `notebooks/02_master_timeline.ipynb` (implementation, not yet created)

---

## Table of Contents

1. [Purpose of the Master Timeline](#1-purpose-of-the-master-timeline)
2. [Contributing Datasets](#2-contributing-datasets)
3. [CSV-to-Event Mapping](#3-csv-to-event-mapping)
4. [Unified Event Schema](#4-unified-event-schema)
5. [Chronological Sorting Strategy](#5-chronological-sorting-strategy)
6. [Support for Downstream AI Models](#6-support-for-downstream-ai-models)
7. [Open Design Decisions](#7-open-design-decisions)

---

## 1. Purpose of the Master Timeline

The **Master Timeline** is the single, authoritative, chronologically-ordered log of all user
activity across the organisation. It merges four event-generating CSV files (`logon`, `device`,
`email`, `file`) and one static dimension (`psychometric`) into a **unified, flat event stream**
where every row represents one discrete action performed by a specific user on a specific machine
at a specific moment in time.

### Why a single timeline?

Insider threat behaviour is not captured by any single data source in isolation. A malicious
actor's footprint is a *sequence of cross-channel actions*:

```
Logon (after hours)
  -> File access (sensitive document)
    -> USB device connected
      -> Email sent externally (with attachment)
        -> Logoff
```

No individual CSV encodes this chain. The Master Timeline stitches these channels together so that:

- **Sequence models** (LSTM) can learn temporal patterns across channels.
- **Anomaly detectors** (Isolation Forest) can score unusual feature combinations within a session.
- **Graph models** (GNN) can model user-machine-action relationships over time.

The Master Timeline is the **foundation** for all subsequent feature engineering, model training,
and inference in the AI Insider Threat Detection System.

---

## 2. Contributing Datasets

All four event-log CSVs contribute events to the timeline. `psychometric.csv` does **not**
generate events - it enriches existing events with static personality scores at join time.

### Event-generating datasets

| Dataset | Role | Event count | Time span |
|---------|------|-------------|-----------|
| `logon.csv` | **Session backbone** - defines when users were active on which machine | 854,859 rows | Jan 2010 - May 2011 |
| `email.csv` | Email send activity - internal & external | 2,629,979 rows | Jan 2010 - May 2011 |
| `file.csv` | File access / copy events | 445,581 rows | Jan 2010 - May 2011 |
| `device.csv` | USB / removable device plug events | 405,380 rows | Jan 2010 - May 2011 |
| **Total** | | **~4,335,799 events** | ~16.5 months |

### Static dimension dataset (enrichment only)

| Dataset | Role | Notes |
|---------|------|-------|
| `psychometric.csv` | Big Five personality scores | 1,000 rows, one per user; no timestamps |

> [!NOTE]
> `http.csv` was **not present** in this dataset version and is therefore not included.
> If a future dataset version includes it, it maps to `event_type = "http"` with `event_details`
> containing `url`, `content_type`, and `bytes_transferred`.

---

## 3. CSV-to-Event Mapping

Every source CSV is mapped to the **same common event format** (defined in section 4).
The mapping process involves:

1. Renaming / selecting columns to match the unified schema.
2. Parsing the `date` string to a `datetime` object.
3. Assigning a fixed `source_dataset` and `event_type` value.
4. Serialising source-specific columns into the `event_details` JSON/dict field.
5. Left-joining psychometric scores on `user`.

---

### 3.1 `logon.csv`

**What it records:** PC login and logout actions - the session lifecycle events.

| Source column | Unified field | Transformation |
|---------------|--------------|----------------|
| `id` | `event_id` | Direct copy |
| `date` | `timestamp` | `pd.to_datetime(date, format="%m/%d/%Y %H:%M:%S")` |
| `user` | `user` | Direct copy |
| `pc` | `pc` | Direct copy |
| *(literal)* | `source_dataset` | `"logon"` |
| `activity` | `event_type` | Map: `"Logon"` -> `"logon"`, `"Logoff"` -> `"logoff"` |
| `activity` | `event_details["activity"]` | Original value preserved in details dict |

**event_type values generated:** `logon`, `logoff`

> [!NOTE]
> `logon.csv` is also used *structurally* to reconstruct `session_id` windows (see section 4.4).
> Every event from other sources inherits a `session_id` derived from the nearest preceding
> `logon` event for the same `(user, pc)` pair.

---

### 3.2 `device.csv`

**What it records:** USB / removable media connect and disconnect events.

| Source column | Unified field | Transformation |
|---------------|--------------|----------------|
| `id` | `event_id` | Direct copy |
| `date` | `timestamp` | `pd.to_datetime(date, format="%m/%d/%Y %H:%M:%S")` |
| `user` | `user` | Direct copy |
| `pc` | `pc` | Direct copy |
| *(literal)* | `source_dataset` | `"device"` |
| `activity` | `event_type` | Map: `"Connect"` -> `"device_connect"`, `"Disconnect"` -> `"device_disconnect"` |
| `activity` | `event_details["activity"]` | Original value preserved |

**event_type values generated:** `device_connect`, `device_disconnect`

> [!NOTE]
> Only ~265 of 1,000 users appear in `device.csv`. Events for users *not* present simply
> do not appear with these event types - no synthetic null rows are injected.

---

### 3.3 `email.csv`

**What it records:** Email send events. Each row is one email sent by a user.

| Source column | Unified field | Transformation |
|---------------|--------------|----------------|
| `id` | `event_id` | Direct copy |
| `date` | `timestamp` | `pd.to_datetime(date, format="%m/%d/%Y %H:%M:%S")` |
| `user` | `user` | Direct copy |
| `pc` | `pc` | Direct copy |
| *(literal)* | `source_dataset` | `"email"` |
| *(literal)* | `event_type` | `"email_sent"` |
| `to` | `event_details["to"]` | Raw string (semicolon-delimited); parsed at feature-engineering time |
| `cc` | `event_details["cc"]` | Raw string; `null` when missing |
| `bcc` | `event_details["bcc"]` | Raw string; `null` when missing |
| `from` | `event_details["from_addr"]` | Sender email address (renamed to avoid Python keyword clash) |
| `size` | `event_details["size_bytes"]` | Integer; email size in bytes |
| `attachments` | `event_details["attachments"]` | Integer attachment count |
| `content` | `event_details["content_snippet"]` | First 256 chars of bag-of-words content |

**event_type values generated:** `email_sent`

> [!NOTE]
> The `to`, `cc`, `bcc`, and `from` fields are kept raw at this stage. Parsing recipients
> into lists and deriving `is_external_email` (i.e., `to` does not contain `@dtaa.com`) is
> deferred to feature engineering.

---

### 3.4 `file.csv`

**What it records:** File access / copy operations performed by a user on a machine.

| Source column | Unified field | Transformation |
|---------------|--------------|----------------|
| `id` | `event_id` | Direct copy |
| `date` | `timestamp` | `pd.to_datetime(date, format="%m/%d/%Y %H:%M:%S")` |
| `user` | `user` | Direct copy |
| `pc` | `pc` | Direct copy |
| *(literal)* | `source_dataset` | `"file"` |
| *(literal)* | `event_type` | `"file_access"` |
| `filename` | `event_details["filename"]` | Full filename string (e.g., `EYPC9Y08.doc`) |
| `filename` extension | `event_details["file_extension"]` | Extracted extension: `.doc`, `.pdf`, `.jpg`, `.txt` |
| `content` first token | `event_details["file_magic_hex"]` | Hex magic bytes prefix (e.g., `D0-CF-11-E0-A1-B1-1A-E1`) |
| `content` | `event_details["inferred_file_type"]` | Mapped from magic hex (see table below) |
| `content` | `event_details["content_snippet"]` | Full content column (raw) |

**event_type values generated:** `file_access`

**Magic byte to file type mapping:**

| Hex prefix | Inferred type |
|-----------|--------------|
| `D0-CF-11-E0-A1-B1-1A-E1` | `doc` (MS Office Compound Document) |
| `25-50-44-46-2D` | `pdf` |
| `FF-D8` | `jpg` |
| `5A-44-4F-39` | `zip` |

---

### 3.5 `psychometric.csv` (dimension enrichment - not an event source)

Left-joined onto every event row after the union step, matching on
`event.user = psychometric.user_id`.

| Source column | Unified field | Notes |
|---------------|--------------|-------|
| `O` | `psych_openness` | Big Five Openness score (range: 14-50) |
| `C` | `psych_conscientiousness` | Big Five Conscientiousness score |
| `E` | `psych_extraversion` | Big Five Extraversion score |
| `A` | `psych_agreeableness` | Big Five Agreeableness score |
| `N` | `psych_neuroticism` | Big Five Neuroticism score |

> [!IMPORTANT]
> `psychometric.csv` uses column name `user_id` while all event files use `user`.
> The join must be written as: `event_table.user = psychometric.user_id`

---

## 4. Unified Event Schema

### 4.1 Core fields (always present on every row)

| Field | Type | Description | Example |
|-------|------|-------------|---------|
| `event_id` | `str` | Original unique event UUID from the source CSV | `{J1S3-L9UU75BQ-7790ATPL}` |
| `timestamp` | `datetime` | Parsed event time | `2010-01-02 07:21:06` |
| `user` | `str` | Employee identifier (`XXXNNNN`) | `MOH0273` |
| `pc` | `str` | Machine identifier (`PC-NNNN`) | `PC-6699` |
| `source_dataset` | `str` | Originating CSV file name | `"logon"`, `"device"`, `"email"`, `"file"` |
| `event_type` | `str` | Specific action type | `"logon"`, `"logoff"`, `"device_connect"`, `"device_disconnect"`, `"email_sent"`, `"file_access"` |
| `event_details` | `dict` | Source-specific payload (see section 4.2) | Varies by event_type |

---

### 4.2 `event_details` sub-schema per event_type

`event_details` is a dictionary whose keys vary by `event_type`. Serialised as `jsonb` in
PostgreSQL or a `struct` / JSON column in Parquet.

#### For `event_type` in {`logon`, `logoff`}

| Key | Type | Source |
|-----|------|--------|
| `activity` | `str` | `logon.activity` original value (`"Logon"` or `"Logoff"`) |

#### For `event_type` in {`device_connect`, `device_disconnect`}

| Key | Type | Source |
|-----|------|--------|
| `activity` | `str` | `device.activity` original value (`"Connect"` or `"Disconnect"`) |

#### For `event_type` = `email_sent`

| Key | Type | Source |
|-----|------|--------|
| `to` | `str` | `email.to` - semicolon-delimited recipient list |
| `cc` | `str or null` | `email.cc` - null if absent |
| `bcc` | `str or null` | `email.bcc` - null if absent |
| `from_addr` | `str` | `email.from` - sender address |
| `size_bytes` | `int` | `email.size` |
| `attachments` | `int` | `email.attachments` |
| `content_snippet` | `str` | First 256 chars of `email.content` |

#### For `event_type` = `file_access`

| Key | Type | Source |
|-----|------|--------|
| `filename` | `str` | `file.filename` |
| `file_extension` | `str` | Extracted from filename (e.g., `.doc`) |
| `file_magic_hex` | `str` | First hex token from `file.content` |
| `inferred_file_type` | `str` | Mapped from magic hex (`doc`, `pdf`, `jpg`, `zip`) |
| `content_snippet` | `str` | `file.content` raw column value |

---

### 4.3 Psychometric enrichment fields

Constant per user; `null` only if user has no record in `psychometric.csv` (expected to be rare).

| Field | Type | Big Five trait |
|-------|------|---------------|
| `psych_openness` | `int or null` | Openness (O) |
| `psych_conscientiousness` | `int or null` | Conscientiousness (C) |
| `psych_extraversion` | `int or null` | Extraversion (E) |
| `psych_agreeableness` | `int or null` | Agreeableness (A) |
| `psych_neuroticism` | `int or null` | Neuroticism (N) |

---

### 4.4 Derived / computed fields

Computed during the Master Timeline build step - not present in any source CSV.

| Field | Type | How derived | Anomaly significance |
|-------|------|-------------|---------------------|
| `session_id` | `str or null` | UUID per `(user, pc, logon_time -> logoff_time)` window; other events inherit it via time-range join | Enables session-level aggregation; `null` = outside known session |
| `is_after_hours` | `bool` | `timestamp.hour < 7 or timestamp.hour >= 19` | Key anomaly signal for all three models |
| `is_weekend` | `bool` | `timestamp.dayofweek >= 5` | Secondary anomaly signal |
| `day_of_week` | `int` | `timestamp.dayofweek` (0=Monday .. 6=Sunday) | Cyclical temporal feature |
| `hour_of_day` | `int` | `timestamp.hour` (0-23) | Cyclical temporal feature |
| `within_session` | `bool` | `session_id is not null` | Event outside any session = suspicious |

---

### 4.5 Complete schema summary

```
MasterTimelineEvent {
    // --- Core identity (always populated) ---
    event_id          : str
    timestamp         : datetime
    user              : str          // XXXNNNN format, e.g. MOH0273
    pc                : str          // PC-NNNN format, e.g. PC-6699
    source_dataset    : str          // "logon" | "device" | "email" | "file"
    event_type        : str          // "logon" | "logoff" | "device_connect"
                                     // | "device_disconnect" | "email_sent"
                                     // | "file_access"

    // --- Source-specific payload ---
    event_details     : dict         // keys vary by event_type (see section 4.2)

    // --- Psychometric enrichment (from psychometric.csv, via user join) ---
    psych_openness          : int | null   // Big Five O
    psych_conscientiousness : int | null   // Big Five C
    psych_extraversion      : int | null   // Big Five E
    psych_agreeableness     : int | null   // Big Five A
    psych_neuroticism       : int | null   // Big Five N

    // --- Derived temporal fields (computed at build time) ---
    session_id        : str | null   // UUID of enclosing logon-logoff session
    is_after_hours    : bool         // true if hour < 7 or hour >= 19
    is_weekend        : bool         // true if dayofweek >= 5
    day_of_week       : int          // 0-6 (0 = Monday)
    hour_of_day       : int          // 0-23
    within_session    : bool         // true if session_id is not null
}
```

---

## 5. Chronological Sorting Strategy

### Primary sort key

After the union of all four event tables, the Master Timeline is sorted by:

```
ORDER BY user ASC, timestamp ASC
```

This produces a **per-user chronological sequence** of all events, interleaving event types
naturally. The sort is performed *after* all joins and enrichment are complete.

### Why sort by `user` first?

- All downstream models operate at the **user level**.
- Sorting by `(user, timestamp)` groups each user's full history into a contiguous block,
  making slicing trivial via `df.groupby("user")`.
- A secondary global `(timestamp)`-only sort can be derived cheaply when needed for
  organisation-wide anomaly detection.

### Timestamp precision and tie-breaking

- All source timestamps are `MM/DD/YYYY HH:MM:SS` - second-level precision only.
- Ties within the same second for the same user are **not resolved** with a secondary sort key.
  The relative order of same-second events from different sources is non-deterministic and
  considered irrelevant at this precision.
- If sub-second ordering is ever required, `event_id` UUID can serve as a stable tiebreaker
  (deferred to implementation).

### Session-relative sequencing

Within a session, events are sorted by `timestamp`, preserving the natural causal chain:

```
logon -> file_access -> device_connect -> email_sent -> logoff
```

This ordering is directly consumed by the LSTM as input sequences without re-sorting.

### Storage format recommendations

| Format | Recommendation | Rationale |
|--------|---------------|-----------|
| **Parquet** | Primary artefact | Columnar; preserves `datetime` dtype; fast partial reads |
| **PostgreSQL** | API-serving copy | Index on `(user, timestamp)` mandatory for query performance |
| **CSV** | Inspection only | Loses `datetime` dtype; not suitable for model training |

The Parquet file should be written in the final sorted order so model-training code can read
sequences without re-sorting.

---

## 6. Support for Downstream AI Models

The Master Timeline is the **single input artefact** that all three AI models consume - either
directly or after a thin, model-specific feature engineering step.

---

### 6.1 Isolation Forest

**Input requirement:** Flat, per-event or per-session numerical feature vectors.
No sequence structure required.

**How the Master Timeline enables it:**

| Timeline field | Usage |
|---------------|-------|
| `is_after_hours` | Direct binary feature |
| `is_weekend` | Direct binary feature |
| `hour_of_day` | Numerical (or sin/cos encoded) |
| `day_of_week` | Numerical |
| `within_session` | Binary - event outside session is anomalous |
| `event_type` | One-hot encoded or frequency-aggregated |
| `source_dataset` | One-hot encoded |
| `event_details["size_bytes"]` | Numerical (email size) |
| `event_details["attachments"]` | Numerical (attachment count) |
| `psych_openness .. psych_neuroticism` | Direct numerical personality features |

**Two supported aggregation modes:**

1. **Event-level:** Each timeline row is one Isolation Forest sample.
2. **Session-level:** Group by `(user, session_id)`; aggregate to produce session vectors.
   The `session_id` field makes this grouping trivial.

**Example session-level aggregate features:**

| Feature | Derivation |
|---------|-----------|
| `n_events_in_session` | Count of rows per `session_id` |
| `n_email_events` | Count where `event_type = "email_sent"` |
| `n_device_events` | Count where `event_type` starts with `"device_"` |
| `n_file_events` | Count where `event_type = "file_access"` |
| `total_bytes_sent` | Sum of `event_details["size_bytes"]` |
| `after_hours_ratio` | Mean of `is_after_hours` |
| `total_attachments` | Sum of `event_details["attachments"]` |

---

### 6.2 LSTM

**Input requirement:** Variable-length ordered sequences, one per user or per session,
in strict chronological order.

**How the Master Timeline enables it:**

| Timeline property | LSTM usage |
|------------------|-----------|
| Sorted by `(user, timestamp)` | User sequences ready via `df.groupby("user")` - no re-sort |
| `event_type` | Integer-encoded primary token at each sequence step |
| `hour_of_day`, `day_of_week` | Temporal position features concatenated to step embedding |
| `is_after_hours`, `is_weekend` | Context flags at each step |
| `psych_*` fields | User-level context vector: prepended to sequence or used to initialise hidden state |
| `session_id` | Enables session-windowed training (shorter, more uniform sequences) |
| `event_details` | Source-specific numericals (email size, attachments, file type) at each step |

**Two supported sequence granularities:**

1. **Full user history** - one sequence per user (~16.5 months). Requires truncation at training time.
2. **Session windows** - one sequence per `(user, session_id)`. Shorter and more uniform.
   Directly supported by the `session_id` field.

**Step feature vector (per event in sequence):**

```
step = [
    event_type_int,     // integer-encoded event_type
    hour_of_day,        // 0-23
    day_of_week,        // 0-6
    is_after_hours,     // 0 or 1
    is_weekend,         // 0 or 1
    within_session,     // 0 or 1
    size_bytes,         // email size (0 for non-email events)
    attachments,        // attachment count (0 for non-email events)
    file_type_int,      // integer-encoded inferred_file_type (0 for non-file events)
]
```

**User context vector (constant per user):**

```
user_ctx = [psych_openness, psych_conscientiousness,
            psych_extraversion, psych_agreeableness, psych_neuroticism]
```

---

### 6.3 GNN (Graph Neural Network)

**Input requirement:** A graph of entities (users, machines) connected by interactions
(events), with node and edge feature vectors.

**How the Master Timeline enables it:**

The Master Timeline naturally encodes a **bipartite interaction graph**:

```
User nodes --- (session edges) --- Machine nodes
```

#### Node types derived from the timeline

| Node type | Source field | Node features |
|-----------|-------------|--------------|
| **User** | Unique `user` values | `psych_*` scores + activity volume statistics |
| **Machine** | Unique `pc` values | Event volume, distinct user count, session count |

#### Edge types derived from the timeline

| Edge type | Derivation | Edge features |
|-----------|-----------|--------------|
| **User -> Machine (session)** | `(user, pc)` pairs via `session_id` | Session count, after-hours ratio, event type breakdown |
| **User -> User (email)** | `event_details["to"]` / `event_details["from_addr"]` for `email_sent` events | Email count, attachment flag, external flag |
| **Sequential (event -> event)** | Consecutive events within same `session_id` | Event type pair, time delta |

#### Additional graph structures supported

| Graph | Description | Enabling timeline field |
|-------|-------------|------------------------|
| **User-Machine bipartite** | Primary graph - users and PCs as two node sets | `user`, `pc`, `session_id` |
| **User co-presence** | Two users connected if they share same PC in overlapping sessions | `session_id` + `pc` overlap |
| **Email communication** | User-to-user directed edges from email data | `event_details["to"]`, `event_details["from_addr"]` |
| **Sequential event** | Events as nodes connected by temporal order within a session | `session_id` + sort by `timestamp` |

#### Example heterogeneous graph schema (PyTorch Geometric style)

```
HeteroData {
    user:    { x: [1000, 5]  }     // 1000 users, 5 psych features
    machine: { x: [1003, 4]  }     // 1003 PCs, 4 aggregated features
    (user, session, machine): edge_index, edge_attr
    (user, sends, user):      edge_index, edge_attr  // email graph
    (event, next, event):     edge_index, edge_attr  // sequential within session
}
```

---

## 7. Open Design Decisions

| # | Question | Options | Recommendation |
|---|----------|---------|----------------|
| 1 | **Storage format for `event_details`** | (a) Flat columns with nulls for irrelevant sources; (b) JSON/dict column | Use JSON in Parquet at timeline level; promote to flat columns at feature engineering time |
| 2 | **Session reconstruction for orphan events** | `session_id = null` vs. synthetic session | Set to `null`; `within_session = False` already signals anomaly. Avoid synthetic sessions to prevent feature distortion |
| 3 | **After-hours threshold** | Hardcoded vs. configurable | Define as a named constant (`BUSINESS_HOURS_START = 7`, `BUSINESS_HOURS_END = 19`); make config-file-driven later |
| 4 | **Email content storage** | Full content vs. truncated snippet | Store first 256 chars as `content_snippet` in timeline; keep full content in a separate auxiliary table for NLP feature extraction |
| 5 | **Shared PC / multi-user sessions** | Machine-scoped vs. user-scoped `session_id` | Assign `session_id` per `(user, pc, logon_time)` - user-scoped. Overlap on same PC between two users is valid data and a potential collusion signal for GNN |
| 6 | **Chunked loading for `email.csv`** | Full load vs. chunked / streaming | Implementation notebook must use `chunksize=` or Apache Arrow streaming. Does not affect schema design |
| 7 | **Primary sort key** | `(user, timestamp)` vs. `(timestamp)` only | `(user, timestamp)` as primary artefact; `(timestamp)`-only as a cheap derived view |

---

> *This document describes the design of the Master Timeline preprocessing pipeline only.*
> *No preprocessing code has been written.*
> *Implementation begins in `notebooks/02_master_timeline.ipynb`.*
> *See [DATASET_ANALYSIS.md](./DATASET_ANALYSIS.md) and [DATASET_RELATIONSHIPS.md](./DATASET_RELATIONSHIPS.md)*
> *for the structural basis of all decisions made here.*
