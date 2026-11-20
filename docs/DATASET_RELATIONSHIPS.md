# CERT Insider Threat Dataset — Relationship Analysis

> **Based on:** `docs/DATASET_ANALYSIS.md` (executed 2026-07-19)  
> **Dataset path:** `C:\datas`  
> **Purpose:** Document how the five CERT CSV files relate to each other — no data was cleaned, preprocessed, or used for modelling.

---

## Table of Contents

1. [Per-Dataset Identifier Summary](#1-per-dataset-identifier-summary)
2. [Detailed File Profiles](#2-detailed-file-profiles)
   - [device.csv](#21-devicecsv)
   - [email.csv](#22-emailcsv)
   - [file.csv](#23-filecsv)
   - [logon.csv](#24-logoncsv)
   - [psychometric.csv](#25-psychometriccsv)
3. [Cross-Dataset Foreign Key Map](#3-cross-dataset-foreign-key-map)
4. [Entity Relationship Diagram (ERD)](#4-entity-relationship-diagram-erd)
5. [Data Flow Diagram — Unified User Activity Timeline](#5-data-flow-diagram--unified-user-activity-timeline)
6. [Join Reference Card](#6-join-reference-card)
7. [Key Observations](#7-key-observations)

---

## 1. Per-Dataset Identifier Summary

| File | Primary Key | Timestamp Column | Timestamp Format | User FK | Machine FK |
|------|------------|-----------------|-----------------|---------|------------|
| `device.csv` | `id` | `date` | `MM/DD/YYYY HH:MM:SS` (str) | `user` | `pc` |
| `email.csv` | `id` | `date` | `MM/DD/YYYY HH:MM:SS` (str) | `user` | `pc` |
| `file.csv` | `id` | `date` | `MM/DD/YYYY HH:MM:SS` (str) | `user` | `pc` |
| `logon.csv` | `id` | `date` | `MM/DD/YYYY HH:MM:SS` (str) | `user` | `pc` |
| `psychometric.csv` | `user_id` | *(none — static)* | N/A | `user_id` | *(none)* |

> [!IMPORTANT]
> All `date` columns are stored as plain `str`. They must be parsed with  
> `pd.to_datetime(df["date"], format="%m/%d/%Y %H:%M:%S")` before any join on time.

---

## 2. Detailed File Profiles

### 2.1 `device.csv`

**What it records:** USB / removable device plug-in events (Connect / Disconnect).

| Attribute | Value |
|-----------|-------|
| Rows | 405,380 |
| Columns | `id`, `date`, `user`, `pc`, `activity` |
| Primary key | `id` — unique event UUID (`{XXXX-XXXXXXXXXX-XXXXXXXXXX}`) |
| Timestamp | `date` (str) |
| User FK | `user` → `psychometric.user_id` |
| Machine FK | `pc` → shared `pc` namespace across event files |
| Activity values | `Connect`, `Disconnect` |
| Unique users | 265 (out of 1,000 total) — only users who plugged in a device |
| Unique PCs | 971 |
| Date range | 01/02/2010 → 05/16/2011 |

**Connections to other datasets:**
- **→ `logon.csv`**: Join on `user` + `pc` + time window to determine whether the device was plugged in during an active session.
- **→ `email.csv`**: Join on `user` + time to correlate device use with email activity (e.g., plug in USB, then send external email = suspicious pattern).
- **→ `file.csv`**: Join on `user` + `pc` + time to detect file-to-removable-device exfiltration sequences.
- **→ `psychometric.csv`**: Join on `device.user = psychometric.user_id` to enrich device activity with personality profile.

---

### 2.2 `email.csv`

**What it records:** All email send events — both internal (`@dtaa.com`) and external.

| Attribute | Value |
|-----------|-------|
| Rows | 2,629,979 |
| Columns | `id`, `date`, `user`, `pc`, `to`, `cc`, `bcc`, `from`, `size`, `attachments`, `content` |
| Primary key | `id` — unique event UUID |
| Timestamp | `date` (str) |
| User FK | `user` → `psychometric.user_id` |
| Machine FK | `pc` → shared `pc` namespace |
| Notable columns | `to`, `cc`, `bcc` (recipients), `from` (sender address), `size` (bytes), `attachments` (count), `content` (bag-of-words) |
| Missing values | `cc`: 61.5% null, `bcc`: 84.1% null (structurally expected) |
| Unique users | 1,000 (full population) |
| Unique PCs | 1,000 |
| Date range | 01/02/2010 → 05/16/2011 |

**Connections to other datasets:**
- **→ `logon.csv`**: Join on `user` + `pc` to verify email was sent during an active login session.
- **→ `device.csv`**: Join on `user` + time to detect email-after-USB patterns.
- **→ `file.csv`**: Join on `user` + `pc` + time; correlate `attachments > 0` with nearby file access events.
- **→ `psychometric.csv`**: Join on `email.user = psychometric.user_id` to correlate sending behaviour (volume, external ratio) with personality traits.

---

### 2.3 `file.csv`

**What it records:** File access/copy events on the PC. The `content` column begins with hex-encoded file magic bytes identifying file type.

| Attribute | Value |
|-----------|-------|
| Rows | 445,581 |
| Columns | `id`, `date`, `user`, `pc`, `filename`, `content` |
| Primary key | `id` — unique event UUID |
| Timestamp | `date` (str) |
| User FK | `user` → `psychometric.user_id` |
| Machine FK | `pc` → shared `pc` namespace |
| Notable columns | `filename` (accessed file name), `content` (hex magic bytes + text) |
| File types detectable | `.doc` (`D0-CF-11-E0-A1-B1-1A-E1`), `.pdf` (`25-50-44-46-2D`), `.jpg` (`FF-D8`), `.txt`/`.zip` (`5A-44-4F-39`) |
| Unique users | 264 (out of 1,000) |
| Unique PCs | 956 |
| Date range | 01/02/2010 → 05/16/2011 |

**Connections to other datasets:**
- **→ `logon.csv`**: Join on `user` + `pc` to verify file access occurred within an active session window.
- **→ `device.csv`**: Join on `user` + `pc` + time; file access immediately before a device Connect event = potential exfiltration.
- **→ `email.csv`**: Join on `user` + time; file access followed by email with attachment = potential data leak.
- **→ `psychometric.csv`**: Join on `file.user = psychometric.user_id` to enrich file access activity with personality profile.

---

### 2.4 `logon.csv`

**What it records:** PC login/logout events. This is the **session backbone** — it defines when a user was actively working on a machine.

| Attribute | Value |
|-----------|-------|
| Rows | 854,859 |
| Columns | `id`, `date`, `user`, `pc`, `activity` |
| Primary key | `id` — unique event UUID |
| Timestamp | `date` (str) |
| User FK | `user` → `psychometric.user_id` |
| Machine FK | `pc` → shared `pc` namespace |
| Activity values | `Logon`, `Logoff` |
| Unique users | 1,000 (full population) |
| Unique PCs | 1,003 (slightly more than users — shared machines exist) |
| Date range | 01/02/2010 → 05/17/2011 (longest span of all files) |

**Connections to other datasets:**
- **→ `device.csv`**: Session boundary for USB activity. Pair each `Connect`/`Disconnect` with the enclosing `Logon`/`Logoff` window.
- **→ `email.csv`**: Session boundary for email activity. Emails sent outside session hours are anomalous.
- **→ `file.csv`**: Session boundary for file access. File events outside session hours are anomalous.
- **→ `psychometric.csv`**: Join on `logon.user = psychometric.user_id` to correlate session duration and after-hours logins with personality.

> [!NOTE]
> `logon.csv` is the **anchor table** for constructing the unified user activity timeline.  
> All other event tables should be aligned to session windows defined by `(user, pc, Logon_time, Logoff_time)` pairs derived from this file.

---

### 2.5 `psychometric.csv`

**What it records:** Static Big Five personality assessment scores for each employee. One row per user — no timestamps.

| Attribute | Value |
|-----------|-------|
| Rows | 1,000 (one per employee) |
| Columns | `employee_name`, `user_id`, `O`, `C`, `E`, `A`, `N` |
| Primary key | `user_id` — format `XXXNNNN` (e.g., `CEL0561`) |
| Timestamp | None — static snapshot |
| User FK | `user_id` → `user` in all event files |
| Machine FK | None |
| Score range | Integer scores ~14–50 per trait |

**Big Five trait legend:**

| Column | Trait | Low score | High score |
|--------|-------|-----------|------------|
| `O` | Openness | Conventional, prefers routine | Creative, curious |
| `C` | Conscientiousness | Impulsive, disorganised | Disciplined, reliable |
| `E` | Extraversion | Reserved, solitary | Sociable, outgoing |
| `A` | Agreeableness | Competitive, critical | Cooperative, empathetic |
| `N` | Neuroticism | Emotionally stable | Anxious, moody |

**Connections to other datasets:**
- **→ All event files**: Join on `psychometric.user_id = <event>.user` to enrich any event record with personality data.
- Acts as a **dimension table** (static attributes) while all other files are **fact tables** (time-series events).

> [!IMPORTANT]
> `psychometric.csv` uses `user_id` instead of `user`. This naming inconsistency means joins must be written as:  
> `ON event_table.user = psychometric.user_id`

---

## 3. Cross-Dataset Foreign Key Map

The diagram below shows every join relationship between the five files.

```
┌──────────────────────────────────────────────────────────────────┐
│                     SHARED COLUMNS                               │
│                                                                  │
│  device.csv   ─── user ──┐                                       │
│  email.csv    ─── user ──┤──► psychometric.user_id               │
│  file.csv     ─── user ──┤                                       │
│  logon.csv    ─── user ──┘                                       │
│                                                                  │
│  device.csv   ─── pc ───┐                                        │
│  email.csv    ─── pc ───┤──► shared PC namespace (PC-NNNN)       │
│  file.csv     ─── pc ───┤                                        │
│  logon.csv    ─── pc ───┘                                        │
│                                                                  │
│  device.csv   ─── date ─┐                                        │
│  email.csv    ─── date ──┤──► temporal join (time window)        │
│  file.csv     ─── date ──┤                                       │
│  logon.csv    ─── date ──┘                                       │
└──────────────────────────────────────────────────────────────────┘
```

### Join Matrix

| | `device` | `email` | `file` | `logon` | `psychometric` |
|---|---|---|---|---|---|
| **`device`** | — | `user`, `pc`, `date` (time) | `user`, `pc`, `date` (time) | `user`, `pc`, `date` (time) | `user = user_id` |
| **`email`** | `user`, `pc`, `date` (time) | — | `user`, `pc`, `date` (time) | `user`, `pc`, `date` (time) | `user = user_id` |
| **`file`** | `user`, `pc`, `date` (time) | `user`, `pc`, `date` (time) | — | `user`, `pc`, `date` (time) | `user = user_id` |
| **`logon`** | `user`, `pc`, `date` (time) | `user`, `pc`, `date` (time) | `user`, `pc`, `date` (time) | — | `user = user_id` |
| **`psychometric`** | `user_id = user` | `user_id = user` | `user_id = user` | `user_id = user` | — |

---

## 4. Entity Relationship Diagram (ERD)

The ERD models the five CSV files as relational entities. `logon.csv` is treated as the **session** anchor from which sessions can be derived; all other event tables reference it temporally.

```mermaid
erDiagram

    PSYCHOMETRIC {
        string user_id PK
        string employee_name
        int O
        int C
        int E
        int A
        int N
    }

    LOGON {
        string id PK
        string date
        string user FK
        string pc FK
        string activity
    }

    DEVICE {
        string id PK
        string date
        string user FK
        string pc FK
        string activity
    }

    EMAIL {
        string id PK
        string date
        string user FK
        string pc FK
        string to
        string cc
        string bcc
        string from
        int size
        int attachments
        string content
    }

    FILE_ACCESS {
        string id PK
        string date
        string user FK
        string pc FK
        string filename
        string content
    }

    %% Static dimension relationship
    PSYCHOMETRIC ||--o{ LOGON       : "user_id = user"
    PSYCHOMETRIC ||--o{ DEVICE      : "user_id = user"
    PSYCHOMETRIC ||--o{ EMAIL       : "user_id = user"
    PSYCHOMETRIC ||--o{ FILE_ACCESS : "user_id = user"

    %% Temporal event relationships (via shared user + pc + time window)
    LOGON       ||--o{ DEVICE      : "session window (user + pc + time)"
    LOGON       ||--o{ EMAIL       : "session window (user + pc + time)"
    LOGON       ||--o{ FILE_ACCESS : "session window (user + pc + time)"

    %% Cross-event temporal correlations
    DEVICE      }o--o{ EMAIL       : "user + time correlation"
    DEVICE      }o--o{ FILE_ACCESS : "user + time correlation"
    EMAIL       }o--o{ FILE_ACCESS : "user + time correlation"
```

### ERD Notes

- **`PSYCHOMETRIC`** is a **dimension table** (static, one row per user). It has a one-to-many relationship with every event table through `user_id = user`.
- **`LOGON`** is the **session anchor**. By pairing consecutive `Logon` / `Logoff` events for the same `(user, pc)`, you derive session intervals `[logon_time, logoff_time]` that provide context for all other events.
- **`DEVICE`, `EMAIL`, `FILE_ACCESS`** are **fact tables** (time-ordered events). They relate to each other only through shared `user`, `pc`, and overlapping time windows — there are no direct foreign key constraints between them in the raw CSV files.
- The `id` column in each event table is a unique event UUID, not a foreign key to any other table.

---

## 5. Data Flow Diagram — Unified User Activity Timeline

This diagram shows how all five files are combined to produce a single, per-user activity timeline suitable for behavioural analysis.

```mermaid
flowchart TD
    subgraph RAW["📁 Raw CSV Files (C:\\datas)"]
        L[("logon.csv\n854,859 rows\nLogon · Logoff")]
        D[("device.csv\n405,380 rows\nConnect · Disconnect")]
        E[("email.csv\n2,629,979 rows\nEmail send events")]
        F[("file.csv\n445,581 rows\nFile access events")]
        P[("psychometric.csv\n1,000 rows\nBig Five scores")]
    end

    subgraph PARSE["🔧 Step 1: Parse timestamps (future notebook)"]
        LP["Parse date → datetime\nformat: MM/DD/YYYY HH:MM:SS"]
        DP["Parse date → datetime"]
        EP["Parse date → datetime"]
        FP["Parse date → datetime"]
    end

    subgraph SESSION["🪟 Step 2: Reconstruct sessions from logon.csv"]
        SES["Session table\n(user, pc, session_start, session_end, session_id)"]
    end

    subgraph ENRICH["🔗 Step 3: Enrich events with session_id + personality"]
        DE["Device events\n+ session_id"]
        EE["Email events\n+ session_id"]
        FE["File events\n+ session_id"]
        PE["Personality\ndimension lookup"]
    end

    subgraph UNION["📋 Step 4: Union all event types into activity log"]
        ACT["Unified Activity Log\n(user, pc, event_type, timestamp,\n session_id, payload, personality_scores)"]
    end

    subgraph OUTPUT["📊 Output: Per-user timeline"]
        TL["User Activity Timeline\nSorted by user + timestamp\nReady for feature engineering"]
    end

    %% Parse flows
    L --> LP --> SES
    D --> DP --> DE
    E --> EP --> EE
    F --> FP --> FE
    P --> PE

    %% Session join
    SES --> DE
    SES --> EE
    SES --> FE

    %% Personality join
    PE --> DE
    PE --> EE
    PE --> FE
    PE --> SES

    %% Union
    DE --> ACT
    EE --> ACT
    FE --> ACT
    SES --> ACT

    %% Timeline
    ACT --> TL

    style RAW fill:#1e2a3a,stroke:#4a90d9,color:#e0e8f0
    style PARSE fill:#1a2a1a,stroke:#4caf50,color:#e0f0e0
    style SESSION fill:#2a1e2a,stroke:#9c27b0,color:#f0e0f0
    style ENRICH fill:#2a1a1a,stroke:#ff6b35,color:#f0e8e0
    style UNION fill:#1a1e2a,stroke:#00bcd4,color:#e0f4f8
    style OUTPUT fill:#2a2a1a,stroke:#ffc107,color:#f8f4e0
```

### Data Flow Step-by-Step

| Step | Action | Input | Output |
|------|--------|-------|--------|
| **1. Parse** | Convert `date` str → Python datetime | All 4 event CSVs | Event tables with typed timestamps |
| **2. Sessions** | Pair `Logon`/`Logoff` rows for each `(user, pc)` | `logon.csv` | Session table with `(user, pc, start, end, session_id)` |
| **3a. Enrich events** | Assign `session_id` to each event via time-window join | Device / Email / File events + Session table | Events with session context |
| **3b. Add personality** | Left-join each event table to `psychometric.csv` | All event tables + Psychometric | Events with `O, C, E, A, N` scores |
| **4. Union** | Stack all enriched event tables with a `event_type` discriminator column | Device + Email + File + Sessions | Single unified activity log |
| **5. Sort** | Order by `(user, timestamp)` | Unified activity log | Per-user chronological timeline |

### Event Type Discriminator Values

When the event tables are unioned, a `event_type` column distinguishes the source:

| `event_type` | Source file | Key payload columns |
|-------------|-------------|---------------------|
| `logon` | `logon.csv` | `activity` ∈ {Logon, Logoff} |
| `device` | `device.csv` | `activity` ∈ {Connect, Disconnect} |
| `email` | `email.csv` | `to`, `from`, `size`, `attachments` |
| `file_access` | `file.csv` | `filename`, `content` (magic bytes) |

---

## 6. Join Reference Card

A quick-reference guide for joining the datasets in future notebooks.

### Direct Equality Joins

```python
# All event files → personality dimension
merged = event_df.merge(
    psychometric_df,
    left_on="user",
    right_on="user_id",
    how="left"
)

# Two event files → shared user + pc activity
cross = device_df.merge(
    email_df,
    on=["user", "pc"],
    how="inner",
    suffixes=("_device", "_email")
)
```

### Session Window Join (time-based)

```python
# Reconstruct sessions from logon.csv
# (to be implemented in 02_data_cleaning.ipynb after date parsing)
#
# sessions = (
#     logon_df
#     .sort_values(["user", "pc", "datetime"])
#     .groupby(["user", "pc"])
#     .apply(reconstruct_sessions)  # pairs Logon→Logoff rows
# )
#
# Then join any event to its session:
# event_in_session = pd.merge_asof(
#     event_df.sort_values("datetime"),
#     sessions.sort_values("session_start"),
#     left_on="datetime",
#     right_on="session_start",
#     by=["user", "pc"],
#     direction="backward"
# )
```

### Cross-file Union (activity log)

```python
# event_type column added before union
device_df["event_type"] = "device"
email_df["event_type"]  = "email"
file_df["event_type"]   = "file_access"
logon_df["event_type"]  = "logon"

COMMON_COLS = ["id", "date", "user", "pc", "event_type"]

activity_log = pd.concat([
    logon_df[COMMON_COLS],
    device_df[COMMON_COLS],
    email_df[COMMON_COLS],
    file_df[COMMON_COLS],
], ignore_index=True)
# activity_log.sort_values(["user", "date"], inplace=True)
```

---

## 7. Key Observations

### Schema Consistency

- All four event files (`device`, `email`, `file`, `logon`) share **exactly the same four core columns**: `id`, `date`, `user`, `pc`. This is a deliberate design that makes union straightforward.
- `psychometric.csv` deliberately omits `pc` and `date` — it is a static employee attribute table, not an event log.

### Identifier Naming Inconsistency

- Event files use the column name `user`; `psychometric.csv` uses `user_id`. These values are **identical in format** (`XXXNNNN`) and refer to the same entities.  
  Future code must account for this rename in every join.

### Coverage Asymmetry

| File | Unique users | Coverage |
|------|-------------|---------|
| `logon.csv` | 1,000 | 100% of employees |
| `email.csv` | 1,000 | 100% of employees |
| `psychometric.csv` | 1,000 | 100% of employees |
| `device.csv` | 265 | 26.5% — only active device users |
| `file.csv` | 264 | 26.4% — only active file-access users |

This asymmetry is **structurally meaningful**: the ~265 users in `device.csv` and `file.csv` are a subset who performed removable-device and file-copy operations — potentially the higher-risk population.

### Temporal Alignment

All four event files span approximately **January 2, 2010 → May 17, 2011** (~16.5 months), making full temporal joins valid without date-range filtering. `logon.csv` extends one day further (to 05/17/2011) compared to the other files.

### No Hard Foreign Key Constraints

The raw CSV files have **no enforced referential integrity**. Relationships are **logical** (same value format, same domain), not physical. This means:
- A `user` value in `device.csv` may have no corresponding row in `psychometric.csv` (left join will produce nulls).
- An event's `pc` value may not appear in `logon.csv` for the same user in the same time window (possible data collection gap).

### `logon.csv` as the Session Backbone

`logon.csv` is the only file that can definitively establish **when a user was actively working on a specific PC**. All anomaly detection patterns (after-hours activity, access outside session, multi-PC simultaneous access) depend on first extracting sessions from this file.

---

> *Analysis based on raw dataset schema only — no data was cleaned, preprocessed, or used for modelling.*  
> *See `docs/DATASET_ANALYSIS.md` for per-file statistics.*
