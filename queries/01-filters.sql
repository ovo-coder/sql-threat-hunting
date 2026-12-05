-- ---------------------------------------------------------------------------
-- 01-filters.sql — the six filters this repository started from
--
-- These are the queries from the course activity, rewritten so that the
-- reasoning is visible rather than implied. Every one of them is a filter, not
-- a hunt: they answer "show me this subset", and a subset is not a finding
-- until something is compared against it.
--
-- The commentary on each query says what it does NOT catch. That is the part
-- the original activity left out, and it is the part that matters at 3 a.m.
--
-- Database: data/org.db  (SQLite; see data/build_db.py)
--   log_in_attempts(event_id, username, login_date, login_time, country,
--                   ip_address, success)
--   employees(employee_id, device_id, username, department, office)
-- ---------------------------------------------------------------------------


-- ===========================================================================
-- 1. Failed logins after hours
-- ===========================================================================
-- The scenario: a potential incident happened after business hours, so review
-- failed logins after 18:00.
--
-- Two things worth noticing.
--
-- (a) `success = 0` and `success = FALSE` are the same query here only because
--     SQLite stores booleans as 1/0. In MariaDB, and in the course's own lab,
--     FALSE is a synonym for 0 as well — but in a database where the column is
--     a string ('true'/'false'), `success = 0` silently returns nothing. Check
--     the column type before trusting a false-negative.
--
-- (b) 18:00 is not a security boundary, it is a guess. This query returns 22
--     rows in the default dataset, and most of them are ordinary people
--     working late. The filter is the start of a hunt, not the end of one —
--     see 03-credential-attacks.sql for what to do with the output.

SELECT *
FROM log_in_attempts
WHERE login_time > '18:00'
  AND success = 0
ORDER BY login_date, login_time;


-- ===========================================================================
-- 2. Login attempts on specific dates
-- ===========================================================================
-- The scenario: a suspicious event occurred on 2022-05-09, so review that day
-- and the day before.
--
-- `login_date` is stored as TEXT in ISO 8601 (YYYY-MM-DD). That is deliberate:
-- it sorts correctly as a string, and BETWEEN works on it. This is the single
-- most common source of silent bugs in date queries — with a column like
-- '09/05/2022' the string comparison is wrong for every date after the 12th
-- of any month, and nothing errors.
--
-- The `OR` here is equivalent to `IN (...)`. IN is shorter and, importantly,
-- evaluates the column once rather than twice.

SELECT *
FROM log_in_attempts
WHERE login_date = '2022-05-09'
   OR login_date = '2022-05-08'
ORDER BY login_date, login_time;


-- ===========================================================================
-- 3. Login attempts outside Mexico
-- ===========================================================================
-- The scenario: review activity that did not originate in Mexico.
--
-- The column holds both 'MEX' and 'MEXICO'. In this dataset that is 1,218
-- rows and 169 rows respectively. A query written as `country != 'MEX'`
-- therefore returns all 169 MEXICO rows as if they were foreign logins —
-- a false positive that looks like a finding. `NOT ... LIKE 'MEX%'` covers
-- both spellings.
--
-- This is not a contrived trap. It is what happens when a country field is
-- populated by two systems, or by hand, and it is why "the data is dirty"
-- stops being an excuse the moment it changes a conclusion.

SELECT *
FROM log_in_attempts
WHERE country NOT LIKE 'MEX%'
ORDER BY country, login_date;


-- ===========================================================================
-- 4. Employees in Marketing, East building
-- ===========================================================================
-- The scenario: push a security update to Marketing machines in the East
-- building.
--
-- `office` holds values like 'East-170' and 'North-434'. LIKE 'East%' matches
-- the building; this would also match an office named 'Easterly', which is
-- why the pattern is 'East-%' in 02-asset-scoping.sql — the explicit hyphen is
-- the difference between matching a building and matching a word.
--
-- AND, not OR: both conditions must hold. This is the filter most often got
-- wrong by hand, because "Marketing or East" also returns 203 rows and looks
-- like a bigger, better answer.

SELECT *
FROM employees
WHERE department = 'Marketing'
  AND office LIKE 'East%'
ORDER BY office, username;


-- ===========================================================================
-- 5. Employees in Finance or Sales
-- ===========================================================================
-- The scenario: a different update for Finance and Sales.
--
-- OR combines two values of the same column, so `IN ('Finance','Sales')` is
-- the exact equivalent and reads better. The trap this filter is here to teach
-- is precedence: `WHERE department = 'Finance' OR department = 'Sales' AND
-- office LIKE 'East%'` is not "Finance, or Sales in the East" — AND binds
-- tighter, so it is "Finance anywhere, plus Sales in the East". If you ever
-- need to write that, the parentheses are not optional.

SELECT *
FROM employees
WHERE department IN ('Finance', 'Sales')
ORDER BY department, username;


-- ===========================================================================
-- 6. Everyone not in IT
-- ===========================================================================
-- The scenario: everyone except IT needs the update.
--
-- There are three different ways to write this, and they are not equivalent:
--
--   department != 'Information Technology'    -- NULL if department is NULL
--   NOT department = 'Information Technology' -- identical, same problem
--   department <> 'Information Technology'    -- identical
--
-- All three drop rows where `department` is NULL, because NULL is not equal to
-- anything, including the negation of itself. On this dataset every row has a
-- department so it makes no difference; on a real HR export with a handful of
-- unassigned staff it means those machines never get patched, and no query
-- returns an error to tell you.
--
-- The version below is the one that survives a NULL, written out because the
-- difference matters more than the brevity.

SELECT *
FROM employees
WHERE department IS NULL
   OR department <> 'Information Technology'
ORDER BY department, username;
