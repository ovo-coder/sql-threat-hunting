#!/usr/bin/env python3
"""
build_db.py — generate the organisation database this repository hunts in.

The six queries this repository started from came out of a course activity
whose database was only reachable inside a lab shell, so the queries were
unreproducible: nobody could run them, check the counts, or argue with the
conclusions. This script rebuilds that database — same two tables, same column
names, same MariaDB export shape — with a small amount of deliberate attack
signal planted in it.

Why the signal is planted on purpose
------------------------------------
A dataset that is only benign teaches nothing, and a dataset with obvious
attacks teaches lying: every query returns something and every query is
vindicated. This one is built so that

  * some hunting queries find a real intrusion,
  * some hunting queries find nothing at all, and
  * one query finds a textbook false positive that looks exactly like an attack

All three outcomes are in the write-up. A hunting repo where every query
succeeds has not been tested against an empty result, which is the result you
get most days.

The data is synthetic and every address is from an RFC 5737 documentation
range (RFC 5737 §3, "IPv4 Address Blocks Reserved for Documentation"). None of
the addresses resolve to a real host, and RFC 5737 is reserved precisely so
that examples like this can be published.

Usage
-----
    python data/build_db.py --out data/org.db
    python data/build_db.py --out data/org.db --seed 1 --rows 5000

Author: Lennox Nyemba
Licence: MIT
"""

from __future__ import annotations

import argparse
import random
import sqlite3
from datetime import date, datetime, time, timedelta
from pathlib import Path

# ---------------------------------------------------------------------------
# Reference data.
#
# The country codes are the real ISO 3166-1 alpha-3 codes, because the course
# scenario depends on the messy detail that one country appears in the column
# two different ways. That detail is the whole reason the Mexico query needs
# LIKE rather than '='.
# ---------------------------------------------------------------------------
COUNTRIES = {
    # Two spellings of home. Real exports do this, and it is the reason the
    # Mexico query needs LIKE: 'MEXICO' is part of the office, enough that a
    # query using `country = 'MEX'` silently loses it and reads as a clean
    # result.
    "MEX": 0.82,
    "MEXICO": 0.10,
    # The remainder is a little travel. Kept small on purpose: the first
    # version made foreign countries 33% of all logins, which is absurd for an
    # office of this size and made the "unusual country" signal useless —
    # 216 users showed impossible travel on a normal day.
    "USA": 0.012,
    "CAN": 0.006,
    "GBR": 0.006,
    "DEU": 0.005,
    "FRA": 0.004,
    "BRA": 0.004,
    "IND": 0.005,
    "CHN": 0.005,
    "AUS": 0.003,
    "SWE": 0.002,
    "NGA": 0.002,
    "ZAF": 0.002,
    # The two countries that matter to the planted signals are NOT in this
    # dict: NLD (brute force) and SGP (spray) are added only by the signal
    # generators. ESP appears at a trickle so one traveller is plausible
    # background rather than the only foreign login in the dataset.
    "ESP": 0.001,
}

HOME_COUNTRIES = {"MEX", "MEXICO"}

# Documentation ranges only. The .0 host in each block is used as the "server"
# so that no address is ever mistaken for something real.
MEXICO_EGRESS = [f"198.51.100.{n}" for n in range(2, 60)]
FOREIGN_EGRESS = [f"203.0.113.{n}" for n in range(2, 90)]

DEPARTMENTS = {
    "Marketing": 0.18,
    "Finance": 0.12,
    "Sales": 0.20,
    "Information Technology": 0.14,
    "Human Resources": 0.08,
    "Engineering": 0.18,
    "Legal": 0.05,
    "Support": 0.05,
}

FIRST = ["ana", "bruno", "carla", "daniel", "elena", "farid", "gustavo",
         "hana", "ines", "jorge", "kofi", "lina", "mateo", "nadia", "omar",
         "paula", "quentin", "rosa", "samuel", "tariq", "ursula", "victor",
         "wei", "xavier", "yara", "zoe", "amara", "chen", "diego", "fatima"]
LAST = ["alvarez", "bello", "castro", "diallo", "espinosa", "fernandes",
        "garcia", "haddad", "ibrahim", "jimenez", "kwon", "lopez", "medina",
        "novak", "okafor", "perez", "quiroga", "ramos", "silva", "tanaka",
        "uribe", "vasquez", "wong", "xu", "yilmaz", "zhang"]

BUILDINGS = ["East", "North", "West", "South"]


def weighted(rng: random.Random, dist: dict[str, float]) -> str:
    keys = list(dist)
    return rng.choices(keys, weights=[dist[k] for k in keys], k=1)[0]


def make_employees(rng: random.Random, n: int) -> list[tuple]:
    """(employee_id, device_id, username, department, office)"""
    seen: set[str] = set()
    rows = []
    for i in range(1, n + 1):
        for _ in range(50):
            user = f"{rng.choice(FIRST)}.{rng.choice(LAST)}"
            if user not in seen:
                seen.add(user)
                break
        else:
            user = f"user{i}"          # collision fallback, always unique
            seen.add(user)

        dept = weighted(rng, DEPARTMENTS)
        # Building assignment is NOT uniform: IT and Engineering cluster in
        # North, which is what makes "Marketing in the East building" a
        # non-trivial filter rather than "all of Marketing".
        if dept in ("Information Technology", "Engineering"):
            building = rng.choices(["North", "West", "East"], [0.6, 0.25, 0.15])[0]
        else:
            building = rng.choices(BUILDINGS, [0.4, 0.25, 0.2, 0.15])[0]
        office = f"{building}-{rng.randrange(100, 480, 10)}"
        rows.append((i, f"D{rng.randrange(1000, 9999)}", user, dept, office))
    return rows


def make_logins(rng: random.Random, employees: list[tuple], n: int,
                start: date) -> list[tuple]:
    """(event_id, username, login_date, login_time, country, ip_address, success)

    Six days are generated. Most traffic is ordinary office hours, Monday to
    Friday. Everything unusual is deliberate and is listed in SECURITY_NOTES.md
    so that the finding can be checked against the intent.
    """
    usernames = [e[2] for e in employees]
    weights = [0.4 if e[3] in ("Marketing", "Sales") else 0.1 for e in employees]

    rows: list[tuple] = []
    eid = 1

    def add(day: date, t: time, user: str, country: str, ip: str,
            ok: bool) -> None:
        nonlocal eid
        rows.append((eid, user, day.isoformat(), t.strftime("%H:%M:%S"),
                     country, ip, 1 if ok else 0))
        eid += 1

    # --- ordinary business traffic -----------------------------------------
    # `start` is a Friday, so day 2 is Sunday and day 3 is Monday. Working that
    # out matters: the first version assumed start+3 was a weekday and put the
    # mass of Monday traffic on a Sunday, which made the day-of-week pattern
    # wrong in a way that stayed invisible until the counts were printed per
    # day. The brute force is then timed for the Sunday night, when the only
    # legitimate logins are a handful of remote workers — so the attack is
    # visible as a shape, not just as a number.
    for d in range(6):
        day = start + timedelta(days=d)
        weekend = day.weekday() >= 5
        per_day = int(n / 4 * (0.35 if weekend else 1.0))
        for _ in range(per_day):
            user = rng.choices(usernames, weights=weights, k=1)[0]
            country = weighted(rng, COUNTRIES)
            # Remote egress: every employee has a laptop and works behind the
            # same handful of corporate egress addresses. That is why
            # `accounts_touched` is high for ordinary rows in query 03-1 — and
            # why "one address, many accounts" is NOT by itself suspicious in
            # a VPN-shaped dataset. Worth knowing before writing a rule on it.
            ip = rng.choice(MEXICO_EGRESS if country in HOME_COUNTRIES
                            else FOREIGN_EGRESS)
            # Foreign logins are business travel, so they are rare and they
            # happen in office hours. Without this, a foreign country column
            # alone would flag half the company and the "outside Mexico" hunt
            # would be worthless.
            if country not in HOME_COUNTRIES and rng.random() < 0.55:
                country = weighted(rng, {"MEX": 0.9, "MEXICO": 0.1})
                ip = rng.choice(MEXICO_EGRESS)
            hour = rng.choices(
                [rng.randint(7, 9), rng.randint(9, 17), rng.randint(17, 19),
                 rng.randint(19, 23), rng.randint(0, 6)],
                [0.12, 0.62, 0.12, 0.09, 0.05])[0]
            t = time(hour, rng.randrange(60), rng.randrange(60))
            # Ordinary failures exist and are not suspicious: typos, expired
            # passwords. ~6% is realistic and is what makes "failed login" a
            # useless hunt on its own.
            add(day, t, user, country, ip, rng.random() > 0.06)

    # --- planted signal 1: brute force from one source ----------------------
    # 40 consecutive failures against three accounts from a single address,
    # 02:00-02:20 on the quietest night in the window. This is the shape a WAF
    # would also flag; it is here so that the hunting queries which group by
    # ip_address have something real to find.
    #
    # The date comes from `start`, not from a fixed offset from a hard-coded
    # day. The first version wrote the offset from the literal first date while
    # the data generator had already moved on, and the "brute force" landed on
    # 2022-05-09 — the exact day the course scenario names as suspicious. That
    # collision made the brute force look like ordinary suspicious-day traffic
    # and would have quietly falsified the whole write-up.
    brute_day = start + timedelta(days=2)
    brute_ip = "203.0.113.77"
    brute_targets = rng.sample(usernames, 3)
    for i in range(40):
        t = time(2, i // 2, (i % 2) * 30)
        add(brute_day, t, brute_targets[i % 3], "NLD", brute_ip, i == 39)
    # NLD is deliberately not in COUNTRIES: the country column is free text
    # and a hunt that only looks at countries in your own list will miss it.

    # --- planted signal 2: password spray, one attempt per account ----------
    # 25 accounts tried once or twice each, from three addresses in rotation.
    # Concentration-by-IP is far LOWER here than in a brute force, which is
    # exactly why the brute-force hunt in queries/03 misses it: no single
    # address crosses a threshold. This is the case that makes "group by
    # ip_address" an incomplete hunt rather than a wrong one.
    spray_day = start + timedelta(days=4)
    spray_ips = [f"203.0.113.{n}" for n in (140, 141, 142)]
    for i, user in enumerate(rng.sample(usernames, 25)):
        for k in range(rng.choice([1, 1, 1, 2])):
            t = time(3, (i * 2 + k) // 3, rng.randrange(60))
            add(spray_day, t, user, "SGP", spray_ips[i % 3], False)

    # --- planted signal 3: the false positive -------------------------------
    # One legitimate user, working late from a hotel abroad, fails their
    # password four times in nine minutes and then succeeds. Low volume, one
    # account, real travel. Any threshold that catches this is too tight.
    travel_day = start + timedelta(days=5)
    travel_user = rng.choice(usernames)
    for i in range(4):
        add(travel_day, time(21, 40 + i * 2, 0), travel_user, "ESP",
            "198.51.100.201", False)
    add(travel_day, time(21, 58, 3), travel_user, "ESP", "198.51.100.201", True)

    rows.sort(key=lambda r: (r[2], r[3]))
    # event_id must follow chronological order, so renumber after sorting.
    rows = [(i + 1, *r[1:]) for i, r in enumerate(rows)]
    return rows


SCHEMA = """
CREATE TABLE employees (
    employee_id INTEGER PRIMARY KEY,
    device_id   TEXT NOT NULL,
    username    TEXT NOT NULL UNIQUE,
    department  TEXT NOT NULL,
    office      TEXT NOT NULL
);

CREATE TABLE log_in_attempts (
    event_id    INTEGER PRIMARY KEY,
    username    TEXT NOT NULL,
    login_date  TEXT NOT NULL,
    login_time  TEXT NOT NULL,
    country     TEXT NOT NULL,
    ip_address  TEXT NOT NULL,
    success     INTEGER NOT NULL CHECK (success IN (0, 1))
);

CREATE INDEX idx_login_date  ON log_in_attempts (login_date);
CREATE INDEX idx_login_user  ON log_in_attempts (username);
CREATE INDEX idx_login_ip    ON log_in_attempts (ip_address);
CREATE INDEX idx_emp_dept    ON employees (department);
"""


def build(out: Path, seed: int = 42, employees_n: int = 240,
          logins_n: int = 1400) -> dict:
    rng = random.Random(seed)
    emps = make_employees(rng, employees_n)
    logins = make_logins(rng, emps, logins_n, date(2022, 5, 6))

    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    con = sqlite3.connect(out)
    con.executescript(SCHEMA)
    con.executemany("INSERT INTO employees VALUES (?,?,?,?,?)", emps)
    con.executemany("INSERT INTO log_in_attempts VALUES (?,?,?,?,?,?,?)", logins)
    con.commit()
    con.close()

    return {"employees": len(emps), "logins": len(logins)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="data/org.db", help="output SQLite file")
    ap.add_argument("--seed", type=int, default=42,
                    help="change this and the counts in analysis/ stop matching")
    ap.add_argument("--employees", type=int, default=240)
    ap.add_argument("--logins", type=int, default=1400)
    args = ap.parse_args()

    stats = build(Path(args.out), args.seed, args.employees, args.logins)
    print(f"wrote {args.out}")
    print(f"  employees        {stats['employees']}")
    print(f"  log_in_attempts  {stats['logins']}")
    print("  seed", args.seed,
          "— the numbers in analysis/ assume the default seed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
