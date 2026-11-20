# Analysis of the IAM login dataset

Data: the PostgreSQL tables `login_history`, `org_users`, `user_devices`, `user_baselines` as loaded from CERT r4.2
(1,000 employees, 854,859 logon/logoff events, 2 Jan 2010 to 17 May 2011). Insiders are the 70 r4.2 users in the CERT
answers file. Reproduce with the two scripts in `scripts/analysis/` (export the tables first):

```bash
docker compose exec postgres psql -U <user> <db> -c "\copy (select user_id,ts,device_id,activity,source from login_history order by ts,id) to stdout csv header" > datasets/iam/export/login_history.csv
# same pattern for org_users -> employees.csv, user_devices -> user_devices.csv, user_baselines -> baselines.csv
python scripts/analysis/iam_dataset_profile.py
python scripts/analysis/iam_insider_within_person.py
```

## 1. What the data looks like

| | |
|---|---|
| Events | 470,591 logons, 384,268 logoffs |
| Period | 499 days; about 6,700 logons a week (first and last weeks are partial) |
| Working pattern | Logons are 97.5% Monday to Friday; 61% happen at 07:00 to 08:59, with a smaller lunch-time bump at 12:00 to 13:59 |
| Off-hours | 9.1% of logons are before 07:00, from 19:00, or at a weekend. The average ordinary employee is at about 2.7% |
| Per employee | median 346 logons over the whole period (the 25th percentile is the same value, so a large share of employees have an identical count, which shows how regular the generated data is) |
| Devices per employee | median **1**, mean 24.3, maximum 720 |
| Primary PC | 837 of 1,000 employees do at least 90% of their logons on one PC; 40 do less than half |
| Sessions | median length 8.7 h (mean 7.2 h, max 13.7 h); 18.3% of logons have no matching logoff; 7,350 sessions are longer than 12 h |

## 2. Who is different

* **IT admins are the exception that shapes everything.** 40 ITAdmins (all privileged) have a median of 619 devices each,
  55% of their logons are off-hours (others about 2.7%), and they log on 4x as often (median 1,380 vs 346). Privileged accounts
  overall: 66 people, median 400 devices, 35% off-hours.
* **Device sharing is almost entirely admins.** The average device has 24 employees, but 670 of 1,003 devices have one employee
  making at least 90% of the logons; the long tail of "users per device" is IT staff touching nearly every PC.
* **Concurrent sessions:** 318 employees were logged on to two or more PCs at the same time at some point (17,472 overlaps).
  The top ones are IT admins (e.g. WPR0368, KCF0045, QNP0216), so on their own concurrent logins are a weak signal for admins
  and a stronger one for ordinary staff.
* **Leavers:** 155 employees leave. They have fewer logins (median 264 vs 346). Their last login falls on average 15 days after
  the leaving date I estimated from the monthly LDAP files, which is what month-level data gives you; use the last login as the leaving date.

## 3. Do insiders stand out in login data alone?

Comparing each insider's attack window to **their own** history (not to other job roles, which would only measure role),
against random windows of ordinary employees. AUC 0.5 = no signal, 1.0 = perfect.

| Feature (change vs the person's own normal) | All 70 | Scenario 1 (30) | Scenario 2 (30) | Scenario 3 (10) |
|---|---|---|---|---|
| Logons per day ratio | 0.95 | 0.97 | 0.93 | 0.98 |
| Worst single day (z-score) | 0.90 | 0.97 | 0.83 | 0.93 |
| Off-hours share, change | 0.68 | **0.95** | 0.54 | 0.29 |
| Share of logons on non-primary PC, change | 0.45 | 0.47 | 0.56 | 0.06 |

Simple rules, with how often ordinary windows trip them:

| Rule | Scenario 1 | Scenario 2 | Scenario 3 | Ordinary windows |
|---|---|---|---|---|
| Logons/day at least 2x own normal, or off-hours share up 20 points | **77%** | **0%** | **60%** | 4% |

What this means:

* **Scenario 1 (after-hours logons, USB, upload, then leaves):** clearly visible in logins. Off-hours share jumps by a median
  32 points (AUC 0.95). The IAM layer's off-hours and rate signals catch this group.
* **Scenario 3 (admin sabotage):** a burst of activity (median 2.3x own rate; median worst day 2.2 standard deviations above their own normal),
  but the off-hours share does not rise because admins already work off-hours. Judge admins against their own history.
* **Scenario 2 (job hunting, then data theft before leaving):** **invisible in login data.** Median logon rate 1.2x, no
  off-hours change, no device change (0% flagged). This attack lives in file/USB/web behaviour, so login analysis alone cannot detect it.
  This is the strongest argument for combining the IAM signals with the behavioural models.

## 4. Consequences for the prevention layer

* Login risk should be **per-person relative** (the layer already scores against each user's own working hours and devices); absolute
  rules like "off-hours = suspicious" would flag every admin.
* Treat privileged accounts as their own population when tuning thresholds (their baseline is 35 to 55% off-hours).
* Do not rely on login signals for scenario 2; that is why file/USB events drive the existing alerts.
* "Logon without logoff" (18%) is too common to use as a signal in this data.

## 5. Caveats

* CERT is synthetic, and very regular (a large share of employees have exactly 346 logons). Real organisations are noisier.
* Only 70 insiders (10 in scenario 3), so percentages move a lot with one case. AUCs compare insiders with 600 random ordinary windows; they are
  descriptive, not a validated detector.
* Insider windows and baselines overlap in time; the baseline here excludes the attack window for the same person only.
* Locations and IPs are simulated and were not used in this analysis.
