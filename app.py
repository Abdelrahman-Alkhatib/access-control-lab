"""Turnstile command line.

  python app.py          open the interface
  python app.py check    test all three versions and print the result (exit code 1 if the checked version fails)
  python app.py demo     write the recorded copy used by the portfolio
"""
from __future__ import annotations

import argparse
from pathlib import Path

from lab import matrix, portal
from webapp import ApiError, serve

ROOT = Path(__file__).resolve().parent
PORT = 8107


class Bench:
    def __init__(self):
        self.portals = {k: portal.Portal(k) for k in portal.VERSIONS}
        self.results = {k: matrix.examine(p) for k, p in self.portals.items()}

    def pick(self, args: dict) -> str:
        if (name := str(args.get("version", ""))) not in self.portals:
            raise ApiError("That version does not exist.")
        return name

    def overview(self, _=None) -> dict:
        return {"versions": [{"id": k, "name": portal.VERSIONS[k][0], **{x: r[x] for x in ("tests", "requests", "seconds", "too_open", "too_strict", "findings")}} for k, r in self.results.items()],
                "policy": [{"who": k, "allowed": v} for k, v in matrix.POLICY.items()], "actions": list(matrix.ACTIONS.values())}

    def grid(self, args: dict) -> dict:
        name = self.pick(args)
        return {"cells": self.results[name]["cells"], "people": [{"id": k, "name": v["name"], "role": v["role"]} for k, v in portal.PEOPLE.items()], "source": portal.source(name)}

    def retest(self, args: dict) -> dict:
        name = self.pick(args)
        self.results[name] = matrix.examine(self.portals[name])
        return {"ok": True}

    def send(self, args: dict) -> dict:
        """One request chosen by hand. It can only go to the practice portal."""
        name, who, record, method = self.pick(args), args.get("who"), str(args.get("record", "")), args.get("method")
        if who not in portal.PEOPLE and who != "nobody" or method not in ("GET", "PUT") or not record.isdigit() or len(record) > 6:
            raise ApiError("Choose a person, a record number and an action.")
        p = self.portals[name]
        p.reset()
        body = {str(args.get("field")): args.get("value")} if method == "PUT" else None
        status, answer = matrix.Client(p.address).send(method, f"/people/{record}", None if who == "nobody" else p.sign_in(who), body)
        stored = dict(p.records[record]) if record in p.records else None
        p.reset()
        return {"status": status, "answer": answer, "stored": stored}


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("command", nargs="?", default="serve", choices=["serve", "check", "demo"])
    cli.add_argument("--port", type=int, default=PORT)
    cli.add_argument("--no-browser", action="store_true")
    args = cli.parse_args()
    bench = Bench()
    if args.command == "check":
        for v in bench.overview()["versions"]:
            print(f"{v['name']:15}{v['tests']} tests, {v['too_open']} allowed by mistake, {v['too_strict']} refused by mistake, {len(v['findings'])} findings")
            for f in v["findings"]:
                print(f"    {f['severity']:9}{f['title']} ({f['count']})")
        r = bench.results["checked"]
        return 1 if r["findings"] or r["too_strict"] else 0
    get = {"overview": bench.overview, "grid": bench.grid}
    if args.command == "demo":
        from demo import write_demo
        write_demo(ROOT, get, [("overview", {})] + [("grid", {"version": k}) for k in portal.VERSIONS])
        return 0
    serve(ROOT / "web", get, {"retest": bench.retest, "send": bench.send}, args.port, "Turnstile", not args.no_browser)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
