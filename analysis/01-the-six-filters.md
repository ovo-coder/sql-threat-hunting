# 01 — The six filters, and what each one cannot answer

The starting point for this repository was a course activity: six SQL filters
against a two-table organisation database, each one written to answer a specific
question about login attempts or employee machines.

The activity taught the syntax correctly. What it could not teach is that a
filter is not a finding — that "return all failed logins after 18:00" produces a
list, and a list is only the beginning of an investigation. Each section below
takes one filter, states what it returns in this dataset, and then says what it
does **not** tell you. The second part is the part that matters.

Every count here comes from `python scripts/run_queries.py` against the default
`data/org.db`. If a number disagrees with that output, this document is wrong.

---

## The schema

```
log_in_attempts(event_id, username, login_date, login_time, country, ip_address, success)
employees      (employee_id, device_id, username, department, office)
```

`success` is 1 or 0. `login_date` is ISO 8601 text (`YYYY-MM-DD`), which sorts
correctly as a string. There is no timezone column — noted here because it
becomes a finding later.

---

## 1. Failed logins after hours — returns **20 rows**

```sql
SELECT * FROM log_in_attempts
WHERE login_time > '18:00' AND success = 0;
```

**What it answers:** which failed attempts happened after the office closed.

**What it cannot answer:** whether any of them were an attack. Of the 20 rows,
19 are ordinary people working late in Mexico and one is a single failed attempt
from Germany. There is no pattern in the list because a filter cannot express a
pattern — it can only express a condition.

That is why the hunting layer exists. The same question, asked as a shape
instead of a condition, is `03-credential-attacks.sql` query 1: group by source,
count attempts, look at the *failure rate*. That query finds one address at a
97.5% failure rate across 40 attempts. This query, the filter, cannot.

**The trap in `success = 0`:** it works here because the column is an integer.
In a table where the column is text (`'true'`/`'false'`, or `'Y'`/`'N'`), the
same query returns zero rows and raises no error. A false negative that looks
like a clean result is worse than a crash, because nobody investigates a
clean result.

---

## 2. Logins on specific dates — returns **512 rows**

```sql
SELECT * FROM log_in_attempts
WHERE login_date = '2022-05-09' OR login_date = '2022-05-08';
```

**What it answers:** everything that happened on the two days in question.

**What it cannot answer:** which of the 512 rows matter. 512 rows is not an
investigation, it is a dump.

**Why the date format is load-bearing:** `login_date` is stored as ISO 8601
text. Compare that with a column storing `'09/05/2022'` — as a string,
`'09/05/2022' > '12/05/2022'` is false, because `'09'` sorts before `'12'`. Any
date comparison on that column is wrong for the entire second half of every
month, and no query returns an error to tell you. Storage format is a security
property, not a formatting preference.

**`OR` vs `IN`:** `IN ('2022-05-09','2022-05-08')` is the same query. It is
worth preferring because it scales without becoming a precedence bug — three
`OR`ed conditions mixed with an `AND` is the exact shape that produces
`WHERE a OR b AND c`, which does not mean what it reads as.

---

## 3. Logins outside Mexico — returns **266 rows** if written naively, **113** if written correctly

This is the most useful query in the repository, because the wrong version looks
right.

The `country` column holds Mexico two different ways: `MEX` (1,450 rows) and
`MEXICO` (154 rows). That is not a contrived trap — it is what happens when a
field is populated by two systems, or by two people, or by the same person on
two different days.

```sql
-- WRONG: returns 266 rows, of which 154 are Mexico
SELECT * FROM log_in_attempts WHERE country != 'MEX';

-- RIGHT: returns 113 rows, none of them Mexico
SELECT * FROM log_in_attempts WHERE country NOT LIKE 'MEX%';
```

**The naive version returns more than twice the correct answer, and 58% of its
output is the thing it was asked to exclude.** An analyst running the first query
would see 266 foreign logins, conclude the company has a serious problem, and
start writing an incident report about 154 people who never left Mexico City.

**What it still cannot answer:** whether a foreign login is hostile. After the
correction the 113 rows break down as:

| Country | Rows | Reading |
|---|---:|---|
| NLD | 40 | brute force, one address, 02:00 |
| SGP | 28 | password spray, three addresses, 03:00 |
| USA, ESP, DEU, BRA, GBR, FRA, CHN, SWE, IND, NGA, CAN, AUS | 45 | ordinary travel, in office hours |

The query cannot tell those three groups apart. `03-credential-attacks.sql`
query 5 is the one that tries, and even it only surfaces the row — the decision
needs context SQL does not have.

---

## 4. Marketing employees in the East building — returns **16 rows**

```sql
SELECT * FROM employees WHERE department = 'Marketing' AND office LIKE 'East%';
```

**What it answers:** the patch scope for one department in one building.

**What it cannot answer:** whether those 16 devices are the right 16 devices,
and whether there are devices nobody has an employee record for.

**`LIKE 'East%'` vs `LIKE 'East-%'`:** the version in the query pack uses the
hyphen, because office codes are `East-170` and a pattern without it would also
match an office called `Easterly`, or a department whose name begins with the
same letters. That is not a hypothetical: the same class of bug is what query 3
of this document is about. Wildcards match characters, not meaning.

**`AND` vs `OR`:** `department = 'Marketing' OR office LIKE 'East-%'` returns
117 rows and is a much more impressive-looking answer. It is also wrong — it
includes every employee in the East building regardless of department. The
larger number is usually the tell.

---

## 5. Finance or Sales — returns **86 rows**

```sql
SELECT * FROM employees WHERE department IN ('Finance','Sales');
```

**What it answers:** the second patch scope.

**What it cannot answer:** nothing much — this filter is genuinely simple, and
that is worth saying. Not every query hides a trap. The one thing to notice is
precedence:

```sql
-- NOT "Finance, or Sales in the East"
WHERE department = 'Finance' OR department = 'Sales' AND office LIKE 'East%'
```

`AND` binds tighter than `OR`, so that parses as "Finance anywhere, plus Sales
in the East". It returns 60 rows where the correct answer is 86 — smaller than
the truth, which is the dangerous direction. A result set that is too small
looks like good news.

---

## 6. Everyone not in IT — returns **203 rows**

```sql
SELECT * FROM employees
WHERE department IS NULL OR department <> 'Information Technology';
```

**What it answers:** the patch scope for everyone outside IT.

**The NULL problem, which is the whole point of this one.** Three obvious
spellings are all buggy in the same way:

```sql
WHERE department != 'Information Technology'     -- drops NULLs
WHERE NOT department = 'Information Technology'  -- drops NULLs
WHERE department <> 'Information Technology'     -- drops NULLs
```

`NULL` is not equal to anything, including the negation of itself. So every row
with an unknown department vanishes from the result — not because it was
excluded, but because the comparison could not be evaluated. On this dataset
there are no NULLs and the three versions are correct. On a real HR export,
the rows that go missing are exactly the ones nobody has finished onboarding:
the contractor, the transfer, the leaver whose record was half-deleted.

The consequence is specific: those machines are never patched, and no query
fails. The count comes back as 203 instead of 205 and nobody notices, because
there is nothing to compare 203 against.

That is why the version in the query pack writes the NULL branch out loud. It
costs one line and it makes the assumption visible.

---

## What the six filters collectively establish

| Claim | Evidence |
|---|---|
| A filter is not a finding | the after-hours filter returns 20 rows and no pattern |
| Storage format changes answers silently | ISO 8601 dates; `'09/05/2022'` breaks every comparison |
| A single wrong character doubles a result set | `!= 'MEX'` → 266 rows; correct → 113 |
| The bigger number is usually the wrong one | `OR` on the Marketing scope returns 117 instead of 16 |
| A missing row is harder to notice than a wrong one | NULL comparison, and precedence, both shrink the result silently |

The last row is the theme of the whole repository. Every failure documented here
is silent: no error, no warning, just a result set that is a little too small or
a little too large and reads as correct.
