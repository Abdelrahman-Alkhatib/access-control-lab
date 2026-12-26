"""A made-up school portal with three ways of deciding who may do what. It listens on this computer only."""
from __future__ import annotations

import copy
import inspect
import json
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PEOPLE = {
    "101": {"id": "101", "name": "Tala", "role": "student", "email": "tala@school.example", "colour": "blue", "grade": 78, "teacher": "201"},
    "102": {"id": "102", "name": "Bilal", "role": "student", "email": "bilal@school.example", "colour": "green", "grade": 85, "teacher": "201"},
    "103": {"id": "103", "name": "Reem", "role": "student", "email": "reem@school.example", "colour": "amber", "grade": 91, "teacher": "202"},
    "201": {"id": "201", "name": "Ms Noor", "role": "teacher", "email": "noor@school.example", "colour": "grey", "grade": None, "teacher": None},
    "202": {"id": "202", "name": "Mr Adam", "role": "teacher", "email": "adam@school.example", "colour": "grey", "grade": None, "teacher": None},
    "301": {"id": "301", "name": "Registrar", "role": "registrar", "email": "office@school.example", "colour": "grey", "grade": None, "teacher": None},
}


class Open:
    """Version 1. Signing in is checked, and nothing else. This is the fault studied in WebGoat."""

    @staticmethod
    def may_read(who, record):
        return True

    @staticmethod
    def shown(who, record):
        return dict(record)

    @staticmethod
    def may_change(who, record, field):
        return True


class Partial:
    """Version 2. A common half repair: students are kept out of other records, but nobody asked which field may change
    or which teacher is asking."""

    @staticmethod
    def may_read(who, record):
        return who["id"] == record["id"] or who["role"] in ("teacher", "registrar")

    @staticmethod
    def shown(who, record):
        return dict(record)

    @staticmethod
    def may_change(who, record, field):
        return who["id"] == record["id"] or who["role"] in ("teacher", "registrar")


class Checked:
    """Version 3. Every request is decided from the person, the record, the action and the field. Anything else is refused."""

    @staticmethod
    def may_read(who, record):
        return who["id"] == record["id"] or who["role"] == "registrar" or (who["role"] == "teacher" and record["teacher"] == who["id"])

    @staticmethod
    def shown(who, record):
        hidden = set() if who["role"] == "registrar" else {"role", "teacher"}
        if who["id"] != record["id"] and who["role"] == "teacher":
            hidden |= {"colour"}
        return {k: v for k, v in record.items() if k not in hidden}

    @staticmethod
    def may_change(who, record, field):
        if field == "colour":
            return who["id"] == record["id"]
        if field == "grade":
            return who["role"] == "teacher" and record["teacher"] == who["id"]
        return field == "role" and who["role"] == "registrar" and who["id"] != record["id"]


VERSIONS = {"open": ("No checks", Open), "partial": ("Half repaired", Partial), "checked": ("Fully checked", Checked)}


def source(name: str) -> str:
    return inspect.getsource(VERSIONS[name][1])


def value_fits(field: str, value) -> bool:
    if field == "grade":
        return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 100
    if field == "role":
        return value in ("student", "teacher", "registrar")
    return field == "colour" and isinstance(value, str) and re.fullmatch(r"[a-z]{3,12}", value) is not None


class Portal:
    def __init__(self, version: str):
        self.rules, self.lock, self.sessions = VERSIONS[version][1], threading.Lock(), {}
        self.reset()
        portal = self

        class Handler(BaseHTTPRequestHandler):
            def answer(self, status, value):
                data = json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def handle_any(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size) if size <= 10_000 else b""
                self.answer(*portal.decide(self.command, self.path, self.headers.get("Authorization", ""), body))

            do_GET = do_PUT = do_POST = do_DELETE = handle_any

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.address = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def reset(self):
        with self.lock:
            self.records = copy.deepcopy(PEOPLE)

    def sign_in(self, person: str) -> str:
        """The lab hands out sessions directly. Passwords are not what is being studied here."""
        token = secrets.token_urlsafe(16)
        self.sessions[token] = person
        return token

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def decide(self, method: str, path: str, authorization: str, body: bytes):
        with self.lock:
            who = self.records.get(self.sessions.get(authorization.removeprefix("Bearer "), ""))
            if not who:
                return 401, {"error": "Sign in first."}
            if method == "GET" and path == "/people":
                return 200, [self.rules.shown(who, r) for r in self.records.values() if self.rules.may_read(who, r)]
            found = re.fullmatch(r"/people/(\d{1,6})", path)
            record = self.records.get(found[1]) if found else None
            # A record that exists but is off limits gets the same answer as one that does not exist.
            missing = 404, {"error": "There is no such record for you."}
            if not record or method not in ("GET", "PUT"):
                return missing
            if method == "GET":
                return (200, self.rules.shown(who, record)) if self.rules.may_read(who, record) else missing
            try:
                change = json.loads(body)
            except ValueError:
                return 400, {"error": "The change is not valid JSON."}
            if not isinstance(change, dict) or not change or not all(value_fits(k, v) for k, v in change.items()):
                return 400, {"error": "Only colour, grade and role can be changed, to sensible values."}
            # All fields are decided before any is written, so a refused change leaves nothing half done.
            if not all(self.rules.may_change(who, record, f) for f in change):
                return (403, {"error": "You may not change that."}) if self.rules.may_read(who, record) else missing
            record.update(change)
            return 200, self.rules.shown(who, record)
