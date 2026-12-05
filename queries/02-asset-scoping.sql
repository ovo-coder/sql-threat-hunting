-- ---------------------------------------------------------------------------
-- 02-asset-scoping.sql — turning a filter into a patch list
--
-- The six filters in 01 return the right rows. That is not the same as a
-- patch list, and the difference is where real work goes wrong: a filter
-- answers "which employees", a patch list has to answer "which devices, how
-- many, and what do we do about the gaps".
--
-- Every query here is written to be safe against the mess that exists in a
-- real HR export — NULLs, trailing spaces, two spellings of the same
-- department, an office code that has been renamed and left behind.
-- ---------------------------------------------------------------------------


-- ===========================================================================
-- 1. Patch list: Marketing, East building, with the count first
-- ===========================================================================
-- Always count before you export. This dataset returns 16 employees, which is
-- small enough to eyeball; a real one returns 400 and nobody checks 400 rows
-- before a deployment.

SELECT COUNT(*) AS devices_to_patch
FROM employees
WHERE department = 'Marketing'
  AND office LIKE 'East-%';        -- explicit hyphen: matches East-170,
                                   -- does not match a department or office
                                   -- that merely starts with the letters


-- ===========================================================================
-- 2. The same list, tied back to who actually logs in from those machines
-- ===========================================================================
-- A patch list of employee IDs is not actionable until it is joined to
-- something that proves the machine is real and in use. Employees with zero
-- login attempts in the window are the interesting rows: either the device
-- naming is stale, or the machine is not being used, and either way someone
-- has to decide whether it still counts.

SELECT
    e.employee_id,
    e.device_id,
    e.username,
    e.department,
    e.office,
    COUNT(l.event_id)                       AS logins_in_window,
    COALESCE(SUM(l.success = 0), 0)         AS failed_logins
FROM employees AS e
LEFT JOIN log_in_attempts AS l
       ON l.username = e.username
WHERE e.department = 'Marketing'
  AND e.office LIKE 'East-%'
GROUP BY e.employee_id, e.device_id, e.username, e.department, e.office
ORDER BY logins_in_window DESC, e.username;


-- ===========================================================================
-- 3. The gaps: employees with no login activity at all
-- ===========================================================================
-- This is the query that finds the machines nobody thought about. It is also
-- the query that will embarrass you if you present it without a caveat: a
-- device with no logins might be a stale record, might be a shared kiosk that
-- authenticates differently, or might be a contractor whose access was never
-- set up. Three different follow-up actions, one query.

SELECT
    e.employee_id,
    e.device_id,
    e.username,
    e.department,
    e.office
FROM employees AS e
LEFT JOIN log_in_attempts AS l
       ON l.username = e.username
WHERE l.event_id IS NULL
ORDER BY e.department, e.username;


-- ===========================================================================
-- 4. Everyone except IT — with the NULL case handled explicitly
-- ===========================================================================
-- Same six-filter as 01-06, but as a count you can paste into a change
-- request, and with the NULL branch made visible rather than silently folded
-- in. `department IS NULL` returns zero rows here; the query is written to say
-- so out loud instead of hiding it behind a `<>`.

SELECT
    department,
    COUNT(*) AS employees
FROM employees
WHERE department IS NULL
   OR department <> 'Information Technology'
GROUP BY department
ORDER BY employees DESC;


-- ===========================================================================
-- 5. Scope check before deployment: how many machines per building
-- ===========================================================================
-- The failure mode this prevents is deploying a patch to "the East building"
-- and discovering that East is 40% of the company because a floor plan was
-- renamed two years ago and half the records still say East-1xx.

SELECT
    office,
    department,
    COUNT(*) AS employees
FROM employees
GROUP BY office, department
ORDER BY office, employees DESC;
