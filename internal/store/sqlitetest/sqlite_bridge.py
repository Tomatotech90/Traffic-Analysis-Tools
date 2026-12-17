"""Test helper: runs SQL from the Go tests in real SQLite (Python's sqlite3).

replay <db> <statements.json>   execute recorded [sql, args] pairs in order
query  <db> <sql> <args.json>   print {"cols": [...], "rows": [[...]]}
"""
import base64
import ipaddress
import json
import re
import sqlite3
import sys


def _regexp(pattern, value):
    if not isinstance(value, str):
        return 0
    return 1 if re.search(pattern, value) else 0


def _cidr(ip, prefix):
    try:
        return 1 if ipaddress.ip_address(ip) in ipaddress.ip_network(prefix, strict=False) else 0
    except (ValueError, TypeError):
        return 0


def _in(args):
    return [base64.b64decode(a["$b"]) if isinstance(a, dict) and "$b" in a else a for a in args]


def _out(v):
    if isinstance(v, (bytes, bytearray, memoryview)):
        return {"$b": base64.b64encode(bytes(v)).decode()}
    return v


def main():
    mode, db = sys.argv[1], sys.argv[2]
    con = sqlite3.connect(db, isolation_level=None)
    con.create_function("regexp", 2, _regexp, deterministic=True)
    con.create_function("tat_cidr", 2, _cidr, deterministic=True)
    if mode == "replay":
        with open(sys.argv[3]) as f:
            stmts = json.load(f)
        for sql, args in stmts:
            con.execute(sql, _in(args))
        con.close()
        print(json.dumps({"sqlite_version": sqlite3.sqlite_version, "statements": len(stmts)}))
    elif mode == "query":
        cur = con.execute(sys.argv[3], _in(json.loads(sys.argv[4])))
        cols = [d[0] for d in cur.description] if cur.description else []
        rows = [[_out(v) for v in r] for r in cur.fetchall()]
        print(json.dumps({"cols": cols, "rows": rows}))
    else:
        sys.exit("bad mode")


main()
