-- ---------------------------------------------------------------------------
-- 03-credential-attacks.sql — the hunting layer
--
-- A filter finds rows. A hunt finds *a shape*. The difference is GROUP BY.
--
-- Everything below groups attempts by something — a source address, an
-- account, a minute — and then asks whether the shape of the group looks like
-- a person or a machine. The thresholds are stated, justified, and wrong on
-- purpose: each one has a case in the data that it gets wrong, and those cases
-- are named in analysis/02-findings.md rather than quietly excluded.
--
-- Order matters when you run these. Start wide (1), then narrow (2, 3), then
-- ask the question the wide query cannot answer (4).
-- ---------------------------------------------------------------------------


-- ===========================================================================
-- 1. Failure rate by source address
-- ===========================================================================
-- The first thing to run on any login table, and the one that pays for itself
-- most often. Sort by volume, not by failure count: a busy legitimate gateway
-- produces more failures than a quiet attacker, and ranking by failures alone
-- puts the noisiest normal thing at the top of your list.
--
-- `HAVING COUNT(*) >= 5` is a volume floor, not a security threshold. Without
-- it the output is full of addresses with one failure, which is not a signal.

SELECT
    ip_address,
    country,
    COUNT(*)                                  AS attempts,
    SUM(success = 0)                          AS failures,
    ROUND(100.0 * SUM(success = 0) / COUNT(*), 1) AS failure_pct,
    COUNT(DISTINCT username)                  AS accounts_touched,
    MIN(login_date || ' ' || login_time)      AS first_seen,
    MAX(login_date || ' ' || login_time)      AS last_seen
FROM log_in_attempts
GROUP BY ip_address, country
HAVING COUNT(*) >= 5
ORDER BY attempts DESC, failures DESC;


-- ===========================================================================
-- 2. Brute force: many failures against FEW accounts, from ONE address
-- ===========================================================================
-- The signature is the ratio, not the volume. 40 attempts spread over 3
-- accounts is a machine guessing at known usernames. 40 attempts spread over
-- 40 accounts is a different attack with a different response — see query 4.
--
-- `accounts_touched BETWEEN 1 AND 5` is the discriminating condition and it is
-- what makes this query specific rather than noisy. Widen it to 40 and the
-- query returns password sprays as well, which is why so many brute-force
-- rules alarm on sprays and get tuned off.

SELECT
    ip_address,
    COUNT(*)                    AS attempts,
    SUM(success = 0)            AS failures,
    COUNT(DISTINCT username)    AS accounts_touched,
    MIN(login_time)             AS first_attempt,
    MAX(login_time)             AS last_attempt,
    login_date
FROM log_in_attempts
WHERE success = 0
GROUP BY ip_address, login_date
HAVING COUNT(*) >= 10
   AND COUNT(DISTINCT username) BETWEEN 1 AND 5
ORDER BY attempts DESC;


-- ===========================================================================
-- 3. Did any brute force succeed?
-- ===========================================================================
-- The most important question in the whole repository, and the one a filter on
-- `success = 0` cannot answer by construction.
--
-- An account that has both failed and successful attempts from the *same*
-- source on the same day is either a user who eventually typed their password
-- correctly, or a successful guess. The only way to tell them apart is the
-- count: 39 failures then a success is a cracked password, 1 failure then a
-- success is a typo.

SELECT
    ip_address,
    username,
    login_date,
    SUM(success = 0)            AS failures,
    SUM(success = 1)            AS successes,
    MIN(login_time)             AS first_attempt,
    MAX(login_time)             AS last_attempt
FROM log_in_attempts
GROUP BY ip_address, username, login_date
HAVING SUM(success = 0) >= 5
   AND SUM(success = 1) >= 1
ORDER BY failures DESC;


-- ===========================================================================
-- 4. Off-hours spray: many accounts, few attempts each, few addresses
-- ===========================================================================
-- This is the query that finds what query 2 cannot. A spray deliberately keeps
-- the per-address, per-account volume under every threshold a brute-force rule
-- uses, so the hunt has to pivot: group by *time window* and count distinct
-- accounts instead of counting attempts.
--
-- WHY IT IS FILTERED TO OFF-HOURS, and this is the correction that makes the
-- query work at all. The first version grouped by date and hour with no time
-- filter, and it was useless: an ordinary 17:00 has 43 distinct accounts
-- logging in, because that is what the end of a working day looks like. The
-- spray at 03:00 with 25 accounts was nowhere near the top of the results.
-- Distinct-account count is only a signal against the background of that same
-- hour — and at 03:00 the background is almost zero.
--
-- The cost of the fix is stated rather than hidden: a spray run during office
-- hours is now invisible to this query. A daytime spray has to be found by
-- comparing against a per-hour baseline, which this dataset is too small to
-- establish.

SELECT
    login_date,
    substr(login_time, 1, 2)        AS hour_utc,
    COUNT(*)                        AS attempts,
    COUNT(DISTINCT username)        AS accounts_touched,
    COUNT(DISTINCT ip_address)      AS sources,
    ROUND(1.0 * COUNT(*) / COUNT(DISTINCT ip_address), 1) AS attempts_per_source,
    SUM(success)                    AS successes
FROM log_in_attempts
WHERE success = 0
  -- 23:00-05:59. Written as two conditions rather than NOT BETWEEN because
  -- the window wraps midnight, and BETWEEN does not.
  AND (substr(login_time, 1, 2) >= '23' OR substr(login_time, 1, 2) <= '05')
GROUP BY login_date, substr(login_time, 1, 2)
HAVING COUNT(DISTINCT username) >= 10
   AND COUNT(DISTINCT ip_address) <= 5
ORDER BY accounts_touched DESC;


-- ===========================================================================
-- 5. The false positive, on purpose
-- ===========================================================================
-- One account, several failures, from a country the company does not operate
-- in, followed by a success. This looks exactly like a compromise and is
-- exactly what a real compromise looks like. It is also what a person on a
-- business trip looks like.
--
-- The query is here because it is the counter-example every "detect an attack
-- with SQL" write-up omits. In this dataset it returns one row: a legitimate
-- user in Spain, four typos, then the correct password nine minutes later.
--
-- Deciding between the two readings is not a SQL problem. It needs a travel
-- record, or a call to the user, or a history of whether this account has ever
-- logged in from that country before. What SQL can do is put the row in front
-- of a human with enough context to ask.

SELECT
    l.username,
    l.login_date,
    l.country,
    l.ip_address,
    COUNT(*)                        AS attempts,
    SUM(l.success = 0)              AS failures,
    SUM(l.success = 1)              AS successes,
    MIN(l.login_time)               AS first_attempt,
    MAX(l.login_time)               AS last_attempt,
    (SELECT COUNT(DISTINCT h.country)
       FROM log_in_attempts AS h
      WHERE h.username = l.username) AS countries_this_user_has_used
FROM log_in_attempts AS l
WHERE l.country NOT LIKE 'MEX%'
GROUP BY l.username, l.login_date, l.country, l.ip_address
HAVING SUM(l.success = 0) >= 3
ORDER BY failures DESC;


-- ===========================================================================
-- 6. Impossible travel, the cheap version
-- ===========================================================================
-- A user succeeding from two countries within a short window. This is the
-- query behind most "impossible travel" alerts, and its weakness is visible in
-- the SQL: it compares clock times with no timezone column, so it is only
-- correct if every timestamp is already UTC. In this dataset they are not
-- labelled either way, which is itself the finding — a table without a
-- timezone is a table whose alerts cannot be trusted.
--
-- Kept because it demonstrates the limitation honestly rather than pretending
-- the query is sound.

SELECT
    username,
    login_date,
    COUNT(DISTINCT country)  AS countries,
    GROUP_CONCAT(DISTINCT country) AS which,
    MIN(login_time)          AS first_login,
    MAX(login_time)          AS last_login
FROM log_in_attempts
WHERE success = 1
GROUP BY username, login_date
HAVING COUNT(DISTINCT country) > 1
ORDER BY countries DESC;
