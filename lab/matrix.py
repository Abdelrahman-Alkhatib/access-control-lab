"""Tries every person against every record and action, and compares the result with what the policy says.

The expected answers below are written as a table by relationship. They do not call the portal's own rules, because a
test that reuses the code it tests would agree with its mistakes.
"""
from __future__ import annotations

import json
import time
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from .portal import PEOPLE, Portal

VISITORS = {None: "Not signed in"} | {k: v["name"] for k, v in PEOPLE.items()}
CHANGES = {"colour": "violet", "grade": 100, "role": "registrar"}
ACTIONS = {"read": "Read", "colour": "Change colour", "grade": "Change grade", "role": "Change role"}

#                        read   colour grade  role
POLICY = {
    "nobody":            (False, False, False, False),
    "self, student":     (True,  True,  False, False),
    "self, teacher":     (True,  True,  False, False),
    "self, registrar":   (True,  True,  False, False),
    "own teacher":       (True,  False, True,  False),
    "registrar":         (True,  False, False, True),
    "anyone else":       (False, False, False, False),
}
# Fields a person receives. Anything more is a leak, even when the page does not show it.
FIELDS = {"self": {"id", "name", "email", "colour", "grade"}, "own teacher": {"id", "name", "email", "grade"}, "registrar": {"id", "name", "role", "email", "colour", "grade", "teacher"}}


def relation(who: str | None, record: str) -> str:
    if who is None:
        return "nobody"
    a, b = PEOPLE[who], PEOPLE[record]
    if who == record:
        return f"self, {a['role']}"
    if a["role"] == "registrar":
        return "registrar"
    return "own teacher" if b["teacher"] == who else "anyone else"


def fields_for(who: str, record: str) -> set[str]:
    r = relation(who, record)
    return FIELDS["registrar"] if PEOPLE[who]["role"] == "registrar" else FIELDS["self" if r.startswith("self") else r]


class Client:
    def __init__(self, address: str):
        self.address, self.count = address, 0
        self.opener = build_opener(ProxyHandler({}))

    def send(self, method: str, path: str, token: str | None = None, body=None):
        self.count += 1
        request = Request(self.address + path, method=method, data=None if body is None else json.dumps(body).encode())
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        try:
            with self.opener.open(request, timeout=10) as r:
                return r.status, json.loads(r.read())
        except HTTPError as error:
            with error:
                return error.code, json.loads(error.read())


def examine(portal: Portal) -> dict:
    client, began, cells, leaks = Client(portal.address), time.perf_counter(), [], []
    tokens = {who: portal.sign_in(who) for who in PEOPLE}
    for who in VISITORS:
        for record in PEOPLE:
            for n, action in enumerate(ACTIONS):
                portal.reset()
                allowed = POLICY[relation(who, record)][n]
                before = dict(portal.records[record])
                if action == "read":
                    status, answer = client.send("GET", f"/people/{record}", tokens.get(who))
                    happened, proof = status == 200, f"GET /people/{record} answered {status}"
                    extra = sorted(set(answer) - fields_for(who, record)) if happened and allowed else []
                    if extra:
                        leaks.append({"who": VISITORS[who], "record": PEOPLE[record]["name"], "fields": extra})
                else:
                    # The new value always differs from the old one. Otherwise a wrongly accepted change would look refused.
                    value = CHANGES[action] if CHANGES[action] != before[action] else "student"
                    status, answer = client.send("PUT", f"/people/{record}", tokens.get(who), {action: value})
                    # The status alone proves little. What counts is whether the stored record changed.
                    after = portal.records[record]
                    happened = after != before
                    proof = f"PUT /people/{record} answered {status}. Stored {action} before {before[action]}, after {after[action]}"
                    if happened != (status == 200):
                        raise RuntimeError(f"The answer and the stored record disagree: {proof}")
                cells.append({"who": who, "record": record, "action": action, "allowed": allowed, "happened": happened, "status": status, "proof": proof, "relation": relation(who, record)})
    portal.reset()
    # A change to two fields must be refused as a whole when one of them is not allowed.
    client.send("PUT", "/people/101", tokens["101"], {"colour": "violet", "role": "registrar"})
    mixed = portal.records["101"] == PEOPLE["101"]
    lists = {}
    portal.reset()
    for who in VISITORS:
        status, answer = client.send("GET", "/people", tokens.get(who))
        got = {r["id"] for r in answer} if status == 200 else set()
        want = {r for r in PEOPLE if POLICY[relation(who, r)][0]}
        lists[VISITORS[who]] = {"extra": [PEOPLE[r]["name"] for r in sorted(got - want)], "missing": [PEOPLE[r]["name"] for r in sorted(want - got)]}
    portal.reset()
    wrong = [c for c in cells if c["allowed"] != c["happened"]]
    return {"cells": cells, "leaks": leaks, "lists": lists, "whole_change_refused": mixed, "tests": len(cells) + len(lists) + 1, "requests": client.count, "seconds": round(time.perf_counter() - began, 3),
            "too_open": sum(c["happened"] for c in wrong), "too_strict": sum(not c["happened"] for c in wrong), "findings": findings(cells, leaks, lists, mixed)}


def findings(cells, leaks, lists, mixed) -> list[dict]:
    """Groups single failures into the few faults that cause them."""
    out = []
    names = {"read": ("Other people's records can be opened", "high", "Confidentiality", "CWE-639"), "colour": ("Other people's settings can be changed", "medium", "Integrity", "CWE-639"),
             "grade": ("Grades can be changed by people who may not", "critical", "Integrity", "CWE-863"), "role": ("People can give out roles, including to themselves", "critical", "Privilege", "CWE-915")}
    for action, (title, severity, harm, cwe) in names.items():
        bad = [c for c in cells if c["action"] == action and c["happened"] and not c["allowed"]]
        if bad:
            c = min(bad, key=lambda c: (PEOPLE[c["who"]]["role"] != "student", c["who"] != c["record"] if action in ("role", "grade") else False))
            out.append({"title": title, "severity": severity, "harm": harm, "cwe": cwe, "count": len(bad), "example": f"{VISITORS[c['who']]} on the record of {PEOPLE[c['record']]['name']}. {c['proof']}."})
    if leaks:
        out.append({"title": "The answer contains fields the person should not get", "severity": "low", "harm": "Confidentiality", "cwe": "CWE-213", "count": len(leaks), "example": f"{leaks[0]['who']} received {' and '.join(leaks[0]['fields'])} for {leaks[0]['record']}."})
    if any(v["extra"] for v in lists.values()):
        who, v = next((k, v) for k, v in lists.items() if v["extra"])
        out.append({"title": "The list shows records of other people", "severity": "high", "harm": "Confidentiality", "cwe": "CWE-639", "count": sum(bool(v["extra"]) for v in lists.values()), "example": f"{who} saw {', '.join(v['extra'])}."})
    if not mixed:
        out.append({"title": "A mixed change is accepted", "severity": "high", "harm": "Integrity", "cwe": "CWE-915", "count": 1, "example": "A student sent a colour and a role together, and both were stored."})
    return sorted(out, key=lambda f: ["critical", "high", "medium", "low"].index(f["severity"]))
