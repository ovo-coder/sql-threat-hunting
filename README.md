# sql-threat-hunting

Six SQL filters, the hunting queries built on top of them, and the two attacks
they find — plus **one query that is wrong and says so.**

Everything here runs. `python data/build_db.py` generates the database,
`python scripts/run_queries.py` runs every query and prints what came back, and
every number in `analysis/` is that output. Nothing is quoted from memory.

```
$ python scripts/run_queries.py

03-credential-attacks.sql  (6 statements)
------------------------------------------------------------------------
  [ 69 rows] 1. Failure rate by source address
  [  1 rows] 2. Brute force: many failures against FEW accounts, from ONE address
  [  1 rows] 3. Did any brute force succeed?
  [  1 rows] 4. Off-hours spray: many accounts, few attempts each, few addresses
  [  4 rows] 5. The false positive, on purpose
  [124 rows] 6. Impossible travel, the cheap version

all statements parsed and ran
```

Row counts are the summary. The value is in what the counts mean, and in the
two rows above that are not attacks.

---

## Why this exists

The starting point was a course activity: six filters against a two-table
organisation database, reachable only inside a lab shell. The queries were
correct and the results were unreproducible — nobody could run them, check the
counts, or argue with the conclusions.

So the database was rebuilt with the same schema, the same column names and the
same MariaDB export shape, with a small amount of deliberate signal planted in
it. Three things follow from that, and only the first is obvious:

1. Some hunts find a real intrusion. Good.
2. Some hunts find **nothing**, which is what most days look like.
3. One hunt finds a **textbook false positive** that no SQL threshold can
   separate from a real compromise.

A repository where every query succeeds has not been tested against an empty
result.

---

## What it found

### A brute force that worked

```
203.0.113.77  |  NLD  |  2022-05-08 (Sunday)  |  02:00:00 – 02:19:30
40 attempts  |  39 failures (97.5%)  |  3 accounts  |  1 success
```

Three accounts, thirteen attempts each, every 30 seconds. `tariq.uribe` failed
thirteen times and then succeeded. That is a cracked password, not a typo — a
typo is one failure.

Four independent reasons this is an attack: a 97.5% failure rate against a
dataset median of **6.6%**; 02:00 on a Sunday; a fixed 30-second cadence across
rotating accounts; and three accounts that belong to other people.

### A spray that hunt 2 cannot see

```
203.0.113.140/.141/.142  |  SGP  |  2022-05-10 03:00  |  25 accounts  |  0 successes
```

Kept under every brute-force threshold on purpose: 11, 9 and 8 attempts per
address, one or two per account. The brute-force hunt requires ten attempts
before it looks. The spray is visible only when the grouping changes — by hour,
counting *distinct accounts* rather than attempts.

Writing that query took two attempts. The first version had no time filter and
ranked an ordinary 17:00 — 43 people going home — above the spray. The
correction, and the threshold it now relies on, is documented in
[`analysis/02-findings.md`](analysis/02-findings.md).

### The false positive

```
jorge.haddad  |  ESP  |  21:40 – 21:58  |  4 failures  |  1 success
```

Repeated failures, a foreign country, a success at the end. Identical in shape
to the compromise above, and it is a man in a Spanish hotel who mistyped his
password four times.

| | Brute force | Traveller |
|---|---|---|
| Accounts | 3, none of them the attacker's | 1, their own |
| Attempts | 40 | 5 |
| Interval | 30 s fixed | 2 min, then 12 min |
| Outcome | success after 13 failures | success after 4 |

Neither account has ESP or NLD in its history, so "new country" does not
separate them either. **A threshold that removes the traveller also removes the
compromise**, because the difference is volume, and volume alone is what every
naive rule already uses. The correct output is both rows, ranked, to a human.

### The query that does not work

`03-credential-attacks.sql` query 6 finds "impossible travel" and returns **124
rows out of 236 users** — every one a false positive. It stays in the repository
because it is the most common form of the query found in the wild, and because
deleting it would leave a document containing only queries that work. It is
marked unsound in the SQL file, with the reason:

- it assumes one login location per user per day, which is false for anyone
  mobile, and 124 users violating an assumption means the assumption is wrong;
- **the schema has no timezone.** `login_time` is `HH:MM:SS` with no offset, so
  comparing a login in Mexico to one in China is meaningless even in principle.

---

## The six filters, and what each cannot answer

[`analysis/01-the-six-filters.md`](analysis/01-the-six-filters.md) takes the
original activity queries one at a time. Each section states what the filter
returns and then what it does **not** tell you, because a filter returns a list
and a list is not a finding.

The one worth knowing before you read the rest:

```sql
-- WRONG: 266 rows, of which 154 are Mexico
SELECT * FROM log_in_attempts WHERE country != 'MEX';

-- RIGHT: 113 rows, none of them Mexico
SELECT * FROM log_in_attempts WHERE country NOT LIKE 'MEX%';
```

The column holds Mexico two ways — `MEX` and `MEXICO` — because that is what
happens when a field is filled in by two systems. **The wrong query returns more
than twice the right answer, and 58% of its output is the thing it was asked to
exclude.** Nobody notices, because both versions run and neither errors.

The others in that document: a date column stored as `'09/05/2022'` breaks every
comparison silently for half of every month; `AND`/`OR` precedence returns 60
rows where the truth is 86; and `department <> 'IT'` drops every row with a NULL
department without saying so.

Every failure in this repository is silent. No errors, no warnings — a result set
that is a little too small or a little too large and reads as correct.

---

## Layout

```
data/
  build_db.py          generates org.db — deterministic, seed 42
  org.db               generated; safe to commit, every address is RFC 5737
queries/
  01-filters.sql       the six original filters, each with its limitation
  02-asset-scoping.sql patch lists, joins, and the employees with no logins
  03-credential-attacks.sql
                       hunts: brute force, spray, false positive, unsound query
analysis/
  01-the-six-filters.md   what each filter answers, and what it cannot
  02-findings.md          the hunts, the false positive, ATT&CK coverage
scripts/
  run_queries.py       runs every statement, prints row counts, exit 0 on success
```

### Running it

```bash
python data/build_db.py --out data/org.db     # 240 employees, 1,717 logins
python scripts/run_queries.py                 # summary
python scripts/run_queries.py -v              # with rows
python scripts/run_queries.py --only 03       # one file
```

No dependencies beyond Python 3.9 and its bundled `sqlite3`.

`org.db` is committed so the repository works on clone, and `build_db.py` is
committed so the database can be rebuilt and checked. Generated with seed 42,
which is also the only seed that reproduces the counts in `analysis/` — change
it and every number in the write-up stops matching, which is why the script says
so on every run.

### On the data

All addresses are RFC 5737 documentation ranges (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`), which exist precisely so that examples can
be published. The people are synthetic, the logins are synthetic, and the attack
is synthetic — designed to have a shape worth detecting rather than to be large.

---

## ATT&CK coverage, including the gaps

| Technique | Detected | Result |
|---|---|---|
| T1110.001 Password Guessing | hunt 2 | **confirmed, one success** |
| T1110.003 Password Spraying | hunt 4 only | detected, no success |
| T1110.004 Credential Stuffing | — | **not covered**: indistinguishable from a spray on these columns |
| T1078 Valid Accounts | hunt 4 (partial) | needs post-login telemetry the schema lacks |

The two dashes are the honest part. Credential stuffing and spraying look the
same in a login table — many accounts, few attempts, foreign source — and
telling them apart needs the breached password list, which no log contains.

---

## What this is not

Not a SIEM rule set, not a detection product, and not a substitute for a
baseline. Every threshold here is a judgement made against one week of synthetic
data, and a real deployment needs months of the organisation's own traffic before
any of these numbers mean anything.

It is a set of queries someone can read, run, disagree with, and check.

---

## Related

- [`detection-engineering`](https://github.com/ovo-coder/detection-engineering)
  — the same discipline applied to packet data: four measurements, three
  controls, one documented miss.
- [`pcap-forensics`](https://github.com/ovo-coder/pcap-forensics) — evidence
  handling, including the findings that came back negative.
- [`pentest-reports`](https://github.com/ovo-coder/pentest-reports) — the
  offensive side.

MIT licensed.
