#!/usr/bin/env python3
"""
run_queries.py — execute every query in queries/ and show what came back.

Why this exists
---------------
Every number quoted in analysis/ is produced by this script. If a count in the
write-up disagrees with this output, the write-up is wrong — that rule is the
point, because a hunting repository whose results cannot be reproduced is a
short story with a schema.

Queries are delimited by `-- ===` header blocks containing a `-- name:` line, so
the .sql files stay readable in a normal SQL client while remaining machine
runnable.

Usage
-----
    python scripts/run_queries.py                       # summary table
    python scripts/run_queries.py --verbose             # full rows
    python scripts/run_queries.py --only 03             # one file
    python scripts/run_queries.py --file queries/03-credential-attacks.sql -v

Exit code is 0 unless a query errors, so this can run in CI as a smoke test
that the SQL still parses against the current schema.

Author: Lennox Nyemba
Licence: MIT
"""

from __future__ import annotations

import argparse
import re
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "data" / "org.db"
QUERY_DIR = ROOT / "queries"

# A statement block starts with a `-- =====` banner. The title sits *between*
# two banners, which means the block that contains the title has no SQL in it
# and is dropped by _has_sql() — so labels cannot be read from blocks. They are
# read from the file once, in document order, and matched to the Nth runnable
# block instead.
BLOCK_RE = re.compile(r"^-- =+\s*$", re.MULTILINE)
TITLE_RE = re.compile(r"^--\s*\d+\.\s*(.+)$", re.MULTILINE)


def split_statements(text: str) -> list[str]:
    """Split a .sql file into runnable statements, keeping the header comment."""
    out: list[str] = []
    current: list[str] = []
    for line in text.splitlines():
        if BLOCK_RE.match(line) and current:
            out.append("\n".join(current).strip())
            current = [line]
        else:
            current.append(line)
    if current:
        out.append("\n".join(current).strip())
    return [s for s in out if _has_sql(s)]


def _has_sql(block: str) -> bool:
    """True if the block contains anything other than comments and blanks."""
    for line in block.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("--"):
            return True
    return False


def titles(text: str) -> list[str]:
    """All `-- N. Title` lines in the file, in order."""
    return [m.group(1).strip() for m in TITLE_RE.finditer(text)]


def label(titles_list: list[str], index: int) -> str:
    if 0 <= index - 1 < len(titles_list):
        return f"{index}. {titles_list[index - 1]}"
    return f"query {index}"


def run(path: Path, verbose: bool) -> int:
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    text = path.read_text(encoding="utf-8")
    statements = split_statements(text)
    names = titles(text)
    errors = 0
    print(f"\n{path.name}  ({len(statements)} statements)")
    print("-" * 72)
    for i, stmt in enumerate(statements, 1):
        name = label(names, i)
        try:
            cur = con.execute(stmt)
            rows = cur.fetchall()
        except sqlite3.Error as exc:
            errors += 1
            print(f"  [ERROR] {name}: {exc}")
            continue
        cols = [c[0] for c in cur.description] if cur.description else []
        print(f"  [{len(rows):>3} rows] {name}")
        if verbose and rows:
            print("        " + " | ".join(cols))
            for r in rows[:12]:
                print("        " + " | ".join(str(v) for v in tuple(r)))
            if len(rows) > 12:
                print(f"        ... {len(rows) - 12} more")
    con.close()
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--verbose", "-v", action="store_true", help="print rows")
    ap.add_argument("--only", help="only files whose name contains this")
    ap.add_argument("--file", help="run one specific file")
    args = ap.parse_args()

    if not DB.is_file():
        print(f"no database at {DB}\nrun: python data/build_db.py --out data/org.db",
              file=sys.stderr)
        return 2

    if args.file:
        files = [Path(args.file)]
    else:
        files = sorted(QUERY_DIR.glob("*.sql"))
        if args.only:
            files = [f for f in files if args.only in f.name]

    if not files:
        print("no query files matched", file=sys.stderr)
        return 2

    total_errors = sum(run(f, args.verbose) for f in files)
    print()
    if total_errors:
        print(f"{total_errors} statement(s) failed")
        return 1
    print("all statements parsed and ran")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
