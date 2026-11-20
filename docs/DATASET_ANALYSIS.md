# CERT Insider Threat Dataset — Analysis Report

> **Generated:** 2026-07-19 10:29:36  
> **Dataset path:** `C:\datas`  
> **Purpose:** Structural exploration only — no data was cleaned, modified, or used for modelling.

> [!NOTE]
> The dataset at `C:\datas` contains **5 CSV files**: `device.csv`, `email.csv`, `file.csv`, `logon.csv`, and `psychometric.csv`.  
> `http.csv` was **not present** in this dataset version and is therefore not included in this report.

---

## Table of Contents

1. [device.csv](#devicecsv)
2. [email.csv](#emailcsv)
3. [file.csv](#filecsv)
4. [logon.csv](#logoncsv)
5. [psychometric.csv](#psychometriccsv)
6. [Cross-File Summary](#cross-file-summary)

---

## 1. device.csv

### Basic Information

| Property | Value |
|----------|-------|
| File name | `device.csv` |
| Size on disk | 27.64 MB |
| Rows | 405,380 |
| Columns | 5 |
| Duplicate rows | 0 |
| Memory usage (loaded) | 40.78 MB |
| Unique users (`user`) | 265 |
| Unique PCs/devices (`pc`) | 971 |

### Column Names and Data Types

| # | Column | dtype |
|---|--------|-------|
| 1 | `id` | `str` |
| 2 | `date` | `str` |
| 3 | `user` | `str` |
| 4 | `pc` | `str` |
| 5 | `activity` | `str` |

### Missing Values

✅ **No missing values detected in any column.**

### First 5 Rows

| id | date | user | pc | activity |
| --- | --- | --- | --- | --- |
| {J1S3-L9UU75BQ-7790ATPL} | 01/02/2010 07:21:06 | MOH0273 | PC-6699 | Connect |
| {N7B5-Y7BB27SI-2946PUJK} | 01/02/2010 07:37:41 | MOH0273 | PC-6699 | Disconnect |
| {U1V9-Z7XT67KV-5649MYHI} | 01/02/2010 07:59:11 | HPH0075 | PC-2417 | Connect |
| {H0Z7-E6GB57XZ-1603MOXD} | 01/02/2010 07:59:49 | IIW0249 | PC-0843 | Connect |
| {L7P2-G4PX02RX-7999GYOY} | 01/02/2010 08:04:26 | IIW0249 | PC-0843 | Disconnect |


### Last 5 Rows

| id | date | user | pc | activity |
| --- | --- | --- | --- | --- |
| {R7R7-Y9VH64MN-4427OTOU} | 05/16/2011 22:27:23 | EIS0041 | PC-0422 | Disconnect |
| {J1G6-G7KE64TX-7505AXXN} | 05/16/2011 22:43:49 | IBB0359 | PC-4176 | Connect |
| {I3V8-Q1KQ57JG-4571IXHJ} | 05/16/2011 22:48:39 | IBB0359 | PC-4176 | Disconnect |
| {W9Y8-O7VO98OA-0160JVWR} | 05/16/2011 23:22:29 | IBB0359 | PC-3620 | Connect |
| {Q1D6-M5WM07CO-7386LSII} | 05/16/2011 23:22:34 | IBB0359 | PC-3620 | Disconnect |


### Data Quality Observations

✅ No obvious data quality issues detected.

> [!NOTE]
> The `date` column is stored as a plain `str` in `MM/DD/YYYY HH:MM:SS` format — it must be parsed with `pd.to_datetime()` before time-series operations.

---

## 2. email.csv

### Basic Information

| Property | Value |
|----------|-------|
| File name | `email.csv` |
| Size on disk | 1.27 GB |
| Rows | 2,629,979 |
| Columns | 11 |
| Duplicate rows | 0 |
| Memory usage (loaded) | 1.44 GB |
| Unique users (`user`) | 1,000 |
| Unique PCs/devices (`pc`) | 1,000 |

### Column Names and Data Types

| # | Column | dtype |
|---|--------|-------|
| 1 | `id` | `str` |
| 2 | `date` | `str` |
| 3 | `user` | `str` |
| 4 | `pc` | `str` |
| 5 | `to` | `str` |
| 6 | `cc` | `str` |
| 7 | `bcc` | `str` |
| 8 | `from` | `str` |
| 9 | `size` | `int64` |
| 10 | `attachments` | `int64` |
| 11 | `content` | `str` |

### Missing Values

| Column | Missing Count | Missing % |
|--------|--------------|-----------|
| `id` | 0 | 0.0000% |
| `date` | 0 | 0.0000% |
| `user` | 0 | 0.0000% |
| `pc` | 0 | 0.0000% |
| `to` | 0 | 0.0000% |
| `cc` | 1,617,054 | 61.4854% ⚠️ |
| `bcc` | 2,212,977 | 84.1443% ⚠️ |
| `from` | 0 | 0.0000% |
| `size` | 0 | 0.0000% |
| `attachments` | 0 | 0.0000% |
| `content` | 0 | 0.0000% |

### Date / Time Range

> Derived from the `date` column (format: `MM/DD/YYYY HH:MM:SS`, stored as `str`).

| Column | Earliest Record | Latest Record | Span |
|--------|----------------|--------------|------|
| `date` | `01/02/2010 07:11:45` | `05/16/2011 21:16:26` | ~16.5 months |

### First 5 Rows

| id | date | user | pc | to | cc | bcc | from | size | attachments | content |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| {R3I7-S4TX96FG-8219JWFF} | 01/02/2010 07:11:45 | LAP0338 | PC-5758 | Dean.Flynn.Hines@dtaa.com;Wade_Harrison@lockheedmartin.com | Nathaniel.Hunter.Heath@dtaa.com | nan | Lynn.Adena.Pratt@dtaa.com | 25830 | 0 | middle f2 systems 4 july techniques powerful destroyed who larger speeds plains part paul hold like followed over decrease actual training international addition geographically side able 34 29 such some appear prairies still 2009 succession yet 23 months mid america could most especially 34 off descend 2010 thus officially southward slope pass finland needed 2009 gulf stick possibility hall 49 montreal kick gulf |
| {R0R9-E4GL59IK-2907OSWJ} | 01/02/2010 07:12:16 | MOH0273 | PC-6699 | Odonnell-Gage@bellsouth.net | nan | nan | MOH68@optonline.net | 29942 | 0 | the breaking called allied reservations former further victories casualties one 18 douglas well sea until difficulty slopes coast message sailed remaining baltic awarded service sending restoration along z33 fjord village experience status cross entrance crashed review midnight up wearing eat glass six own |
| {G2B2-A8XY58CP-2847ZJZL} | 01/02/2010 07:13:00 | LAP0338 | PC-5758 | Penelope_Colon@netzero.com | nan | nan | Lynn_A_Pratt@earthlink.net | 28780 | 0 | slowly this uncinus winter beneath addition exist powered circumhorizontal contain one seasonally off glenn make addition lowered spot visible trigger 37 tails slowly two typically within dissipates then via researchers for 2008 like neptune wind he york entirely located contain |
| {A3A9-F4TH89AA-8318GFGK} | 01/02/2010 07:13:17 | LAP0338 | PC-5758 | Judith_Hayden@comcast.net | nan | nan | Lynn_A_Pratt@earthlink.net | 21907 | 0 | 400 other difficult land cirrocumulus powered probably especially for 37 humidity take conditions has gas bearing word cirrocumulus cirrostratus make deteriorate book edge satellite change regular great temperature before volume tiny college cover or castellanus are balance trail morning continues dissipates see such left one known sage bearing horizontally |
| {E8B7-C8FZ88UF-2946RUQQ} | 01/02/2010 07:13:28 | MOH0273 | PC-6699 | Bond-Raymond@verizon.net;Alea_Ferrell@msn.com;Jane_Mcdonald@juno.com | nan | Odonnell-Gage@bellsouth.net | MOH68@optonline.net | 17319 | 0 | this kmh october holliswood number advised unusually crew have amidst if succession fresh recorded continued and and deteriorated near between attracting down salomon 5th buried riches times embroidered days catholicism first sign against up aware airport merchant many conducted 9 dedicated bristol response spot following either suffered wholly closure spiritual |


### Last 5 Rows

| id | date | user | pc | to | cc | bcc | from | size | attachments | content |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| {L7U1-S3KK01XW-3123TPUC} | 05/16/2011 20:54:18 | HRL0540 | PC-1117 | Hadley.Willa.Hill@dtaa.com;Tarik.Linus.Hubbard@dtaa.com | Hedwig.Regina.Livingston@dtaa.com | nan | Hedwig.Regina.Livingston@dtaa.com | 33088 | 0 | history designed stephen degree ignore them addresses over not ontology over fourth entity fails increasingly pays partial on water wrath ideas present disease contradictory color childhood part shown employed 12 following viewed concept cruel it talbot primary april mollie cant |
| {Q4Y3-X9HV77CL-3290SOZH} | 05/16/2011 20:54:43 | LAF0991 | PC-4973 | Hu.Akeem.Vincent@dtaa.com | Brianna.Rebecca.Mcintyre@dtaa.com;Kermit.Coby.Oliver@dtaa.com | nan | Lucas.Ahmed.Ferrell@dtaa.com | 33249 | 1 | prince prince ahmose ahmose ankh prince prince ahmose prince prince prince prince prince prince prince prince prince prince prince prince prince prince prince prince prince prince prince ahmose prince prince ahmose ahmose prince prince prince prince prince prince ahmose prince prince prince prince prince prince prince prince prince prince |
| {L6B7-F7RU89CD-0355JGGE} | 05/16/2011 21:08:12 | LAF0991 | PC-4973 | Doyle.Grant@netzero.com;HAV856@charter.net | nan | nan | Ferrell.Lucas@sbcglobal.net | 41336 | 1 | lifted documents 65 declined revival 14 unprecedented focused fair royal money than known during 20 680 at advance arwald northumbria enjoyed past required visibly writing never blood relations responsible for direction individuals post july teenager leisure gave dead gave propose history low middle mi asked native few |
| {F4R9-W0OQ41HB-0157JSUE} | 05/16/2011 21:15:35 | JMW0638 | PC-1397 | Eagan.Zephania.Talley@dtaa.com | nan | nan | Jonah.Merritt.Wilder@dtaa.com | 39908 | 0 | their official holmes face arranged among prize down mean when 48 see offspring no group ten during best official rapid create group leading table twice with legs returned so year penultimate image 181 inducted babies good foal listing traced you best |
| {O8D9-S1AR98KA-2325CRWF} | 05/16/2011 21:16:26 | BCM0653 | PC-5717 | VLB5@cox.net | Noel_Foster@netzero.com | nan | BCM6@cox.net | 26412 | 0 | most originally beautiful body word mind righteous robert exploded listeners following links cars peppers insane recalled go began million coaxing reactions 26 confident air lonely from beginning contemplating lost commented some length relationships stage decide rather players party medium above 40 imminent locked twice circumzenithal poorer dogs close cirrus specific 96 rain warm micrometer signal virtually exist was segregated source usually leading under river charity present |


### Data Quality Observations

- ⚠️ `cc`: 1,617,054 missing values (61.49%) — expected behaviour: CC is optional in emails.
- ⚠️ `bcc`: 2,212,977 missing values (84.14%) — expected behaviour: BCC is rarely used.
- ⚠️ `date` column is stored as `str`; requires explicit parsing for temporal analysis.
- ⚠️ `to` field may contain multiple semicolon-delimited addresses — list parsing needed.
- ⚠️ `from` field contains both corporate (`@dtaa.com`) and personal email addresses — indicates internal vs. external communication distinction.
- ℹ️ `content` field contains synthetic bag-of-words text (anonymised); not real email body content.
- ℹ️ `size` and `attachments` are correctly typed as `int64`.

---

## 3. file.csv

### Basic Information

| Property | Value |
|----------|-------|
| File name | `file.csv` |
| Size on disk | 184.11 MB |
| Rows | 445,581 |
| Columns | 6 |
| Duplicate rows | 0 |
| Memory usage (loaded) | 201.53 MB |
| Unique users (`user`) | 264 |
| Unique PCs/devices (`pc`) | 956 |

### Column Names and Data Types

| # | Column | dtype |
|---|--------|-------|
| 1 | `id` | `str` |
| 2 | `date` | `str` |
| 3 | `user` | `str` |
| 4 | `pc` | `str` |
| 5 | `filename` | `str` |
| 6 | `content` | `str` |

### Missing Values

✅ **No missing values detected in any column.**

### Date / Time Range

> Derived from the `date` column (format: `MM/DD/YYYY HH:MM:SS`, stored as `str`).

| Column | Earliest Record | Latest Record | Span |
|--------|----------------|--------------|------|
| `date` | `01/02/2010 07:23:14` | `05/16/2011 23:22:34` | ~16.5 months |

### First 5 Rows

| id | date | user | pc | filename | content |
| --- | --- | --- | --- | --- | --- |
| {L9G8-J9QE34VM-2834VDPB} | 01/02/2010 07:23:14 | MOH0273 | PC-6699 | EYPC9Y08.doc | D0-CF-11-E0-A1-B1-1A-E1 during difficulty overall cannons nonexistent threw authors leadership by rather under upper william an tip few savage expedition survey again trumbull could veteran too clearly single peak away own praise them snapped vessels against all toward |
| {H0W6-L4FG38XG-9897XTEN} | 01/02/2010 07:26:19 | MOH0273 | PC-6699 | N3LTSU3O.pdf | 25-50-44-46-2D carpenters 25 landed strait display channel boats difficulty august 14 south plattsburgh dc effusive earnest roads added find prevent march nonexistent first large strait garage recently strait leading a about young discovery manage navigable draw paid 48 england four run negotiating pushing inferior 8 inferior finally finally used drew mass howe 200 74 it charge cause all advanced world |
| {M3Z0-O2KK89OX-5716MBIM} | 01/02/2010 08:12:03 | HPH0075 | PC-2417 | D3D3WC9W.doc | D0-CF-11-E0-A1-B1-1A-E1 union 24 declined imposed brain employee 21 low action deadlines rear excitement preference toward bullet frank analysis 393 went march hear again floor subdued supreme about do yes up bay ever |
| {E1I4-S4QS61TG-3652YHKR} | 01/02/2010 08:17:00 | HPH0075 | PC-2417 | QCSW62YS.doc | D0-CF-11-E0-A1-B1-1A-E1 becoming period begin general much 1989 earlier black colleagues november 2011 used before him because conflict left concerned directions ignores wrist include executive mandate 50 over washington alternative nomination returned who developed dont king clearing martin began luther any good whisper deceased superior interview lined examination networks encountered individuals 1963 captured often suffered until image year radio maritime 8 patricks maintained twenty |
| {D4R7-E7JL45UX-0067XALT} | 01/02/2010 08:24:57 | HSB0196 | PC-8001 | AU75JV6U.jpg | FF-D8 |


### Last 5 Rows

| id | date | user | pc | filename | content |
| --- | --- | --- | --- | --- | --- |
| {J2Q8-Z4UX02QT-2675RTJI} | 05/16/2011 23:22:31 | IBB0359 | PC-3620 | R8DTDN2Q.txt | 5A-44-4F-39 government operations led wound college slightly days 19 preparation made before georges honorary returned situation been resumed until trench well times national designated poor parish afterwards auxiliary face maj educated one drove 1500 from returned captured charge direction mm firing responded head latters providing embarked liverpool carrying |
| {S3G4-K5PB37EL-4663ADOI} | 05/16/2011 23:22:32 | IBB0359 | PC-3620 | BLHCRL6W.pdf | 25-50-44-46-2D throughout 20 once armed southerly commence this here respected assembling fellow 1916 joncourt following four armed village 1912 prior twelve still several details launched governor field lieutenant 46 16 army 17 transferred very became colonel more coronary several house georges award business age expeditionary granted surrendered |
| {G6G8-X7JK94JA-2703OXCY} | 05/16/2011 23:22:33 | IBB0359 | PC-3620 | ZHMDTTW0.doc | D0-CF-11-E0-A1-B1-1A-E1 companies river england germans 18 has director parish crew halted st played belgium july regiment director 11 leading three december tunnel regardless on bellicourt enemy occupied received cadets well governor been 8 australia front captain liverpool gained marshal 1922 fifty pushed national 1915 waves decorated brothers for holding corporal captain february crematorium member they expeditionary france australian approve course holding situation recovered |
| {H8U9-F5GM78QB-9540DSQM} | 05/16/2011 23:22:33 | IBB0359 | PC-3620 | AC0QL6KF.pdf | 25-50-44-46-2D member august observed selected tank ht enabled early society parish infantry assumed responded cold death rear suddenly demobilisation fighting barrage positions 46 two operations here re appropriated may crematorium scotland having visit 31 16 at he direction temporary heavy them rejoined departed across 1922 supplies for regiment away aboard surveying scotland exercise up very eastern casualties held captain angina twelve business charge ashes charities 1941 took occupied major duty 46th two patrols child |
| {O7W5-J7UI71TW-2695JVNC} | 05/16/2011 23:22:34 | IBB0359 | PC-3620 | OQYLA67J.doc | D0-CF-11-E0-A1-B1-1A-E1 insurance which brothers final exertion six heart alexandria returned who more companies final transferred found 26 1941 sixteen again 3rd majesty sixteen attack sussex outbreak returned exertion kingdom six active this 30th crematorium medical 117th established tank rapidly technical twice until collecting officer taken together 77 corporal captain leg period kingdom paris cemetery appointed medal rose rear fog general north warks 26 having |


### Data Quality Observations

- ℹ️ `content` column starts with hex magic bytes (e.g., `D0-CF-11-E0-A1-B1-1A-E1` = MS Office `.doc`, `25-50-44-46-2D` = PDF, `FF-D8` = JPEG, `5A-44-4F-39` = ZIP/ZDO). This can be used for file type classification.
- ℹ️ `date` stored as `str`; requires parsing.
- ℹ️ `filename` extension variety visible (`.doc`, `.pdf`, `.jpg`, `.txt`) — file type analysis possible from extension.

---

## 4. logon.csv

### Basic Information

| Property | Value |
|----------|-------|
| File name | `logon.csv` |
| Size on disk | 55.80 MB |
| Rows | 854,859 |
| Columns | 5 |
| Duplicate rows | 0 |
| Memory usage (loaded) | 83.52 MB |
| Unique users (`user`) | 1,000 |
| Unique PCs/devices (`pc`) | 1,003 |

### Column Names and Data Types

| # | Column | dtype |
|---|--------|-------|
| 1 | `id` | `str` |
| 2 | `date` | `str` |
| 3 | `user` | `str` |
| 4 | `pc` | `str` |
| 5 | `activity` | `str` |

### Missing Values

✅ **No missing values detected in any column.**

### Date / Time Range

> Derived from the `date` column (format: `MM/DD/YYYY HH:MM:SS`, stored as `str`).

| Column | Earliest Record | Latest Record | Span |
|--------|----------------|--------------|------|
| `date` | `01/02/2010 06:49:00` | `05/17/2011 06:43:35` | ~16.5 months |

### First 5 Rows

| id | date | user | pc | activity |
| --- | --- | --- | --- | --- |
| {X1D9-S0ES98JV-5357PWMI} | 01/02/2010 06:49:00 | NGF0157 | PC-6056 | Logon |
| {G2B3-L6EJ61GT-2222RKSO} | 01/02/2010 06:50:00 | LRR0148 | PC-4275 | Logon |
| {U6Q3-U0WE70UA-3770UREL} | 01/02/2010 06:53:04 | LRR0148 | PC-4124 | Logon |
| {I0N5-R7NA26TG-6263KNGM} | 01/02/2010 07:00:00 | IRM0931 | PC-7188 | Logon |
| {D1S0-N6FH62BT-5398KANK} | 01/02/2010 07:00:00 | MOH0273 | PC-6699 | Logon |


### Last 5 Rows

| id | date | user | pc | activity |
| --- | --- | --- | --- | --- |
| {J8R2-H0FA17MQ-9304VEVQ} | 05/17/2011 04:40:33 | JDF0593 | PC-6301 | Logoff |
| {P3L5-A2AC53JU-4012GIRD} | 05/17/2011 05:21:58 | MLM0950 | PC-9787 | Logoff |
| {P2S0-P1JS62IF-2767BEPH} | 05/17/2011 05:25:33 | IRM0931 | PC-7188 | Logon |
| {Z2U6-I8MA03NC-4963HKBH} | 05/17/2011 06:23:48 | IRM0931 | PC-7188 | Logoff |
| {T0U1-P7DT83QQ-7295ICZR} | 05/17/2011 06:43:35 | BJM0111 | PC-6866 | Logoff |


### Data Quality Observations

- ℹ️ `activity` column has exactly 2 values: `Logon` and `Logoff` — binary categorical, suitable for session reconstruction.
- ℹ️ `date` stored as `str`; requires parsing.
- ℹ️ `logon.csv` spans the longest time window of all files (`06:49:00` through `06:43:35` next day), suggesting 24-hour coverage.
- ℹ️ 1,003 unique PCs across 1,000 unique users implies some users used multiple PCs (expected for a large organisation).

---

## 5. psychometric.csv

### Basic Information

| Property | Value |
|----------|-------|
| File name | `psychometric.csv` |
| Size on disk | 0.04 MB |
| Rows | 1,000 |
| Columns | 7 |
| Duplicate rows | 0 |
| Memory usage (loaded) | 0.08 MB |
| Unique users (`user_id`) | 1,000 |

### Column Names and Data Types

| # | Column | dtype |
|---|--------|-------|
| 1 | `employee_name` | `str` |
| 2 | `user_id` | `str` |
| 3 | `O` | `int64` |
| 4 | `C` | `int64` |
| 5 | `E` | `int64` |
| 6 | `A` | `int64` |
| 7 | `N` | `int64` |

### Missing Values

✅ **No missing values detected in any column.**

### Big Five Personality Trait Columns (O, C, E, A, N)

| Column | Trait | Description |
|--------|-------|-------------|
| `O` | Openness | Curiosity, creativity, openness to new experiences |
| `C` | Conscientiousness | Discipline, organisation, dependability |
| `E` | Extraversion | Sociability, assertiveness, positive emotions |
| `A` | Agreeableness | Trust, cooperation, empathy |
| `N` | Neuroticism | Emotional instability, anxiety, moodiness |

Scores appear to be integer values in the range **14–50** based on sample rows.

### First 5 Rows

| employee_name | user_id | O | C | E | A | N |
| --- | --- | --- | --- | --- | --- | --- |
| Calvin Edan Love | CEL0561 | 40 | 39 | 36 | 19 | 40 |
| Christine Reagan Deleon | CRD0624 | 26 | 22 | 17 | 39 | 32 |
| Jade Felicia Caldwell | JFC0557 | 22 | 16 | 23 | 40 | 33 |
| Aquila Stewart Dejesus | ASD0577 | 40 | 48 | 36 | 14 | 37 |
| Micah Abdul Rojas | MAR0955 | 36 | 44 | 23 | 44 | 25 |


### Last 5 Rows

| employee_name | user_id | O | C | E | A | N |
| --- | --- | --- | --- | --- | --- | --- |
| Dylan Tiger Terry | DTT0076 | 42 | 16 | 34 | 24 | 28 |
| Price Rashad Mullen | PRM0740 | 45 | 40 | 45 | 42 | 27 |
| Florence Gloria Whitney | FGW0853 | 25 | 35 | 20 | 40 | 39 |
| Judith Shaeleigh Hayden | JSH0330 | 20 | 16 | 23 | 24 | 28 |
| Ferris Stone Bender | FSB0399 | 23 | 22 | 15 | 37 | 26 |


### Data Quality Observations

- ℹ️ This is the only **static** file — all other files are event logs with timestamps.
- ℹ️ `user_id` column uses the same `XXXNNNN` format (e.g., `CEL0561`) as the `user` column in event files — **direct join key**.
- ℹ️ `employee_name` is a full name string; useful for display but not for joins.
- ℹ️ All 1,000 users in the psychometric file have unique IDs — good coverage of the organisation.
- ⚠️ Psychometric scores must **not** be treated as ground-truth labels; they are supplementary features only.

---

## Cross-File Summary

### File Overview

| File | Size | Rows | Columns | Duplicates | Memory |
|------|------|------|---------|------------|--------|
| `device.csv` | 27.64 MB | 405,380 | 5 | 0 | 40.78 MB |
| `email.csv` | 1.27 GB | 2,629,979 | 11 | 0 | 1.44 GB |
| `file.csv` | 184.11 MB | 445,581 | 6 | 0 | 201.53 MB |
| `logon.csv` | 55.80 MB | 854,859 | 5 | 0 | 83.52 MB |
| `psychometric.csv` | 0.04 MB | 1,000 | 7 | 0 | 0.08 MB |

### Common Columns Across All Files

_No columns are shared across **all** files._

### Columns Shared by ≥ 2 Files

| Column | Present in # files | Files |
|--------|--------------------|-------|
| `id` | 4 | `device.csv`, `email.csv`, `file.csv`, `logon.csv` |
| `date` | 4 | `device.csv`, `email.csv`, `file.csv`, `logon.csv` |
| `user` | 4 | `device.csv`, `email.csv`, `file.csv`, `logon.csv` |
| `pc` | 4 | `device.csv`, `email.csv`, `file.csv`, `logon.csv` |
| `activity` | 2 | `device.csv`, `logon.csv` |
| `content` | 2 | `email.csv`, `file.csv` |

### User Identifier Columns

| File | User Column | Unique Users |
|------|-------------|-------------|
| `device.csv` | `user` | 265 |
| `email.csv` | `user` | 1,000 |
| `file.csv` | `user` | 264 |
| `logon.csv` | `user` | 1,000 |
| `psychometric.csv` | `user_id` | 1,000 |

### PC / Device Identifier Columns

| File | PC Column | Unique PCs |
|------|-----------|------------|
| `device.csv` | `pc` | 971 |
| `email.csv` | `pc` | 1,000 |
| `file.csv` | `pc` | 956 |
| `logon.csv` | `pc` | 1,003 |

### Columns That Can Be Used to Join Datasets

| Column | Available in |
|--------|-------------|
| `id` | `device.csv`, `email.csv`, `file.csv`, `logon.csv` |
| `date` | `device.csv`, `email.csv`, `file.csv`, `logon.csv` |
| `user` | `device.csv`, `email.csv`, `file.csv`, `logon.csv` |
| `pc` | `device.csv`, `email.csv`, `file.csv`, `logon.csv` |
| `user_id` | `psychometric.csv` |

### Initial Observations

The following are structural observations based purely on schema and statistics — no domain analysis was performed:

**Scale**
- **Total records across all files:** 4,336,799
- **Total raw data size on disk:** ~1.53 GB
- **Total memory when fully loaded:** ~1.80 GB (driven almost entirely by `email.csv`)

**Data Quality**
- Zero duplicate rows detected across all 5 files.
- Zero missing values in all event files except `email.csv` (`cc`: 61.5%, `bcc`: 84.1% missing — structurally expected for optional email fields).
- All `date` columns are stored as plain `str` in `MM/DD/YYYY HH:MM:SS` format; they must be parsed with `pd.to_datetime()` before any temporal analysis.

**Schema Consistency**
- All 4 event files (`device`, `email`, `file`, `logon`) share the same 4 core columns: `id`, `date`, `user`, `pc`.
- No columns are shared across **all 5** files — `psychometric.csv` uses `user_id` (not `user`) and has no `id`, `date`, or `pc`.
- `psychometric.csv` → event files join: `psychometric.user_id = <event>.user`.

**Identifiers & Keys**
- `id` column values follow the pattern `{XXXX-XXXXXXXXXX-XXXXXXXXXX}` — appear to be unique event UUIDs.
- `user` values follow `XXXNNNN` format (e.g., `MOH0273`) — consistent across all event files.
- `pc` values follow `PC-NNNN` format — consistent across all event files.

**Coverage Asymmetry**
- `device.csv` and `file.csv` have only ~264–265 unique users (vs 1,000 in `logon.csv` / `email.csv`) — indicating not all users generated removable device or file activity.
- `email.csv` covers all 1,000 users and 1,000 PCs — broadest coverage.
- `logon.csv` has 1,003 unique PCs (3 more than users) — a small number of users may share PCs.

**Content Observations**
- `file.csv` content column begins with file magic bytes (hex-encoded) followed by synthetic text — file type can be inferred.
- `email.csv` content is synthetic anonymised bag-of-words text, not real email content.
- Dataset time window: **January 2, 2010 → May 17, 2011** (~16.5 months).

**Memory Considerations for Future Notebooks**
- `email.csv` (1.27 GB on disk, 1.44 GB in RAM) should use chunked loading (`chunksize=` parameter) during preprocessing to avoid OOM errors.
- Other files are manageable in a standard 8 GB+ RAM environment.

---

> *Report generated automatically by the AI Insider Threat Detection System.*  
> *No data was cleaned, modified, or used for modelling.*
