# 02 — What the hunts found, and what they missed

Four hunts were run against the organisation database. They produced:

| # | Hunt | Result |
|---|---|---|
| 1 | Failure rate by source address | 69 addresses, one clearly wrong |
| 2 | Brute force: failures vs few accounts | **one confirmed compromise** |
| 3 | Off-hours spray: many accounts, few attempts each | a real spray that hunt 2 **misses** |
| 4 | Impossible travel | 124 rows, all false positives, and the query is unsound |

Plus one discovery that changes how the other four should be read: of the three
suspicious-looking clusters in the data, **two are attacks and one is a man on a
business trip**, and the SQL cannot tell you which is which.

Numbers below come from `python scripts/run_queries.py --verbose`. Reproduce
before believing.

---

## Finding 1 — A successful brute force, from one address, on a Sunday night

**What the log shows**

```
ip 203.0.113.77  |  country NLD  |  40 attempts  |  39 failures (97.5%)
                 |  date 2022-05-08 (Sunday)
                 |  02:00:00 -> 02:19:30
```

Three accounts, round-robin, 13 attempts each, at 30-second intervals for
nineteen and a half minutes. One of the three succeeded.

| Account | Failures | Successes | Window |
|---|---:|---:|---|
| bruno.espinosa | 13 | 0 | 02:01:00 – 02:19:00 |
| carla.bello | 13 | 0 | 02:00:30 – 02:18:30 |
| tariq.uribe | 13 | **1** | 02:00:00 – 02:19:30 |

**Why this is an attack and not a user**

Four independent reasons, and any one alone would be weak:

1. **97.5% failure rate.** Across the 60 addresses with ten or more attempts,
   the median failure rate is **6.6%** and the 90th percentile is 18.2%. Ordinary
   accounts fail because of typos and expired passwords, and that is the
   realistic baseline. 39 failures in 40 attempts sits outside the distribution
   by a wide margin.
2. **The clock.** 02:00 on a Sunday. The dataset has 162 rows that day, and the
   spread is almost entirely ordinary weekend and night-shift traffic within
   business hours.
3. **The cadence.** Exactly 30 seconds apart, across three accounts in
   rotation. A human typing a wrong password retries in seconds or not at all;
   a script sleeps.
4. **The account is not the attacker's.** Three different accounts from one
   address is credential guessing, not a login.

**The part that matters most:** `tariq.uribe` had 13 failures and then **a
success**. That is a cracked password, not a typo — a typo produces one failure,
not thirteen.

**What to do**

- Force a password reset on `tariq.uribe` and review everything that account did
  after 02:19:30. The log ends; the activity does not.
- Block `203.0.113.77` at the edge, but treat that as hygiene rather than
  remediation — the password is already known.
- Look for the same three usernames being attempted from any other address. In
  this dataset there are none; in a real one that is the difference between one
  attempt and a campaign.

**ATT&CK:** T1110.001 — Brute Force: Password Guessing.

---

## Finding 2 — The spray that hunt 2 does not see

**What the log shows**

```
ip 203.0.113.140, .141, .142  |  country SGP
25 accounts touched  |  28 attempts  |  0 successes
2022-05-10 (Tuesday)  |  03:00 -> 03:59
```

Twenty-five accounts, one or two attempts each, from three addresses in a
rotation. Not a single success.

**Why hunt 2 misses it.** Hunt 2 requires `COUNT(*) >= 10` grouped by
address and day. These three addresses have **11, 9 and 8** attempts
respectively — two of the three are below the floor. Even with the floor
removed, the `accounts_touched BETWEEN 1 AND 5` condition excludes all three,
because each address touched 8 or 9 accounts.

This is not a bug in hunt 2. It is the definition of a spray: deliberately kept
under every threshold that a brute-force rule uses. The only way to see it is to
change the grouping — hunt 3 groups by **hour** and counts **distinct accounts**:

```
2022-05-10  hour 03  |  28 attempts  |  25 accounts  |  3 sources
```

25 accounts from 3 sources in one hour.

**That query had to be fixed before it could be trusted.** The first version
grouped by date and hour with no time filter, and it was useless: 124 rows, with
an ordinary 17:00 sitting at the top on 43 distinct accounts, because that is
what the end of a working day looks like. The spray at 03:00 did not appear
anywhere near the top.

The fix restricts the window to 23:00–05:59 — and it is not a clean separation.
At 03:00 the other nights in the window touch **8, 1, 1, 5 and 4** distinct
accounts. Five, not zero. So the correct threshold is not "any accounts at 03:00
is suspicious", it is "more than a handful", and `HAVING ... >= 10` is a
judgement sitting between a background of 8 and a spray of 25. Move the
threshold to 5 and the 06 May night fires as a false positive. That is the
actual trade, and the earlier version of this document claimed a clean
background of zero, which was not true.

**The cost of that fix, stated rather than hidden:** a spray run during office
hours is now invisible to this query, and there is no per-hour baseline in a
week of synthetic data to compare against. The fix traded one blind spot for
another, which is what tuning usually does.

**What to do**

- Nothing about credentials is compromised — zero successes, so this is a
  failed campaign against a list.
- The useful action is the signal itself: 25 valid usernames means the
  attacker has an account list. Ask where it came from; the answer is usually
  more important than the attempt.
- Write the detection as "distinct accounts per hour > 10, sources < 5", not as
  a per-IP threshold. The per-IP version is the one that misses this.

**ATT&CK:** T1110.003 — Brute Force: Password Spraying.

**The honest limitation:** hunt 3's `HAVING COUNT(DISTINCT username) >= 10` is
as arbitrary as the threshold it replaces. A slower spray — 10 accounts an hour
for six hours instead of 25 in one — would fail both hunts. Nothing in this
repository detects a patient attacker, because detecting one requires a baseline
of what a normal hour looks like, and one week of synthetic data is not a
baseline.

---

## Finding 3 — The false positive: a man in a Spanish hotel

One account, four failures, nine minutes, then a success:

```
jorge.haddad  |  ESP  |  198.51.100.201  |  21:40 – 21:58  |  4 fails, 1 success
```

On every count that hunt 5 applies, this is the same shape as the compromise in
finding 1: repeated failures, a foreign country, a success at the end. **It is
also a legitimate user on a business trip.**

Why it is benign, and how a human can tell:

| Signal | Brute force (finding 1) | Traveller (finding 3) |
|---|---|---|
| Accounts involved | 3 (none of them the attacker's) | 1 (their own) |
| Attempts | 40 | 5 |
| Interval | 30 s, fixed | 2 min, then a 12 min gap |
| Country in that user's history | no — NLD never appears again | no — but ESP is one of three countries this user has used |
| Outcome | success after 13 failures | success after 4, then nothing further in the window |

**None of those distinctions are in the SQL.** Query 5 returns both rows. Sorting
them requires a travel record, an HR calendar, or a phone call — and every
"detect compromise with SQL" write-up quietly omits the row where that is true.

The query does one thing to help: it returns
`countries_this_user_has_used`, so the analyst can see that `jorge.haddad` has
logged in from MEX and FRA before and ESP is new — while `203.0.113.77` is a
first-time country for all three of its targets. That is context, not a verdict.

**One thing this dataset cannot show, which is worth saying.** `jorge.haddad`
has eleven ordinary logins from MEX, one from FRA and now five from ESP. A real
traveller's history would show a coherent progression — weeks in one country,
then a move — and with seventeen rows spread over six days there is no history
to reason from. Any judgement about the ESP login here rests on the volume of
the attack, not on the user's pattern, because there is barely a pattern to
read. A real investigation would need months of data before the query meant
anything.

**The lesson, stated plainly:** a rule tuned tight enough to catch finding 1
without producing finding 3 does not exist on this evidence. Any threshold that
removes the traveller also removes the compromise, because they differ in volume
by a factor of eight and in nothing else that SQL can see. The right output is
both rows, ranked, to a human.

---

## Finding 4 — The hunt that is wrong, and why it is in the repository

Query 6, "impossible travel", returns **124 rows**. Every one of them is a false
positive, and the query should not be trusted even if they were not.

What it does: finds users who authenticated from more than one country on the
same day. What it returns: 124 rows out of 236 users who log in at all, on
ordinary days, from Mexico, the USA, China, Brazil — because this dataset models
laptops on a corporate egress pool, and remote workers, and the query has no
notion of *when*.

Two defects, and the second is the serious one:

1. **It assumes one login location per user per day**, which is false for anyone
   who is mobile. 124 of 236 users violating an assumption means the assumption
   is wrong, not the users.
2. **It compares clock times with no timezone column.** `login_time` has no
   timezone and the database does not say whether it is UTC or local. A
   comparison between a 09:00 login in Mexico and a 22:00 login in China is
   meaningless without knowing which clock each one is on — and both columns
   here are simply `HH:MM:SS` with no offset anywhere in the schema.

**Why it stays in the repository:** because it is the most common form of this
query found in the wild, and because deleting it would make the repository look
like it only contains queries that work. It is marked, in the SQL file itself,
as unsound. A reader who wants impossible travel done properly needs geolocation
history per account plus a timezone-aware timestamp — neither of which this
schema has, and saying so is more useful than a query that pretends.

---

## The cross-cutting finding: there is no timezone in this database

`login_time` is `HH:MM:SS`. There is no offset, no UTC marker, and no second
column recording local time. Every time-based hunt in this repository — after
hours, brute-force cadence, spray-in-one-hour — silently assumes the column
means one consistent thing.

That assumption is invisible until it is wrong, and then it is wrong in a way
that produces false negatives rather than errors. A spray running at 03:00 in
the attacker's timezone might be 09:00 in the log; a filter for "after hours"
would never see it.

This is a schema defect, not a query defect. The fix is one column, and the
reason to write it down is that the cost of not having it is spread across every
query that touches time — which is most of them.

---

## ATT&CK coverage, and what is not covered

| Technique | Detected by | Result |
|---|---|---|
| T1110.001 Brute Force: Password Guessing | hunt 2, hunt 3 | **confirmed, one success** |
| T1110.003 Brute Force: Password Spraying | hunt 3 only | detected, no success |
| T1110.004 Credential Stuffing | — | **not covered**; would look identical to a spray in this data |
| T1078 Valid Accounts | hunt 3 (partially) | would need post-login telemetry, which this schema lacks |
| T1078.004 Cloud Accounts | — | no cloud telemetry in scope |

The two rows with a dash are the honest part of the table. Credential stuffing
is not distinguishable from spraying using only these columns — both are "many
accounts, few attempts, foreign source" — and detecting it needs the breached
password list to compare against, which no log contains.
