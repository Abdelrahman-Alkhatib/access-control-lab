import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from lab import matrix, portal  # noqa: E402


class Lab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.portals = {k: portal.Portal(k) for k in portal.VERSIONS}
        cls.results = {k: matrix.examine(p) for k, p in cls.portals.items()}

    @classmethod
    def tearDownClass(cls):
        for p in cls.portals.values():
            p.close()

    def ask(self, version, who, method, path, body=None):
        p = self.portals[version]
        p.reset()
        return matrix.Client(p.address).send(method, path, p.sign_in(who) if who else None, body)

    def test_every_combination_is_tried(self):
        self.assertEqual(len(self.results["open"]["cells"]), 7 * 6 * 4)

    def test_open_version_accepts_every_change_by_anyone_signed_in(self):
        for c in self.results["open"]["cells"]:
            self.assertEqual(c["happened"], c["who"] is not None, c["proof"])

    def test_checked_version_has_no_fault(self):
        r = self.results["checked"]
        self.assertEqual((r["findings"], r["too_open"], r["too_strict"], r["leaks"], r["whole_change_refused"]), ([], 0, 0, [], True))
        self.assertFalse(any(v["extra"] or v["missing"] for v in r["lists"].values()))

    def test_open_version_shows_the_webgoat_fault(self):
        status, answer = self.ask("open", "101", "GET", "/people/102")
        self.assertEqual((status, answer["name"]), (200, "Bilal"))
        self.ask("open", "101", "PUT", "/people/102", {"role": "registrar"})
        self.assertEqual(self.portals["open"].records["102"]["role"], "registrar")

    def test_half_repair_stops_reading_but_not_self_promotion(self):
        self.assertEqual(self.ask("partial", "101", "GET", "/people/102")[0], 404)
        self.assertEqual(self.ask("partial", "101", "PUT", "/people/101", {"role": "registrar"})[0], 200)
        titles = {f["title"] for f in self.results["partial"]["findings"]}
        self.assertIn("People can give out roles, including to themselves", titles)

    def test_signing_in_is_always_needed(self):
        for version in portal.VERSIONS:
            self.assertEqual(self.ask(version, None, "GET", "/people/101")[0], 401)
        self.assertEqual(matrix.Client(self.portals["checked"].address).send("GET", "/people", "guess")[0], 401)

    def test_refused_record_looks_like_a_missing_one(self):
        self.assertEqual(self.ask("checked", "101", "GET", "/people/102"), self.ask("checked", "101", "GET", "/people/999"))
        self.assertEqual(self.ask("checked", "101", "PUT", "/people/102", {"colour": "red"}), self.ask("checked", "101", "PUT", "/people/999", {"colour": "red"}))

    def test_two_fields_are_refused_together(self):
        self.assertEqual(self.ask("checked", "101", "PUT", "/people/101", {"colour": "red", "grade": 100})[0], 403)
        self.assertEqual(self.portals["checked"].records["101"], portal.PEOPLE["101"])

    def test_strange_changes_are_refused(self):
        for body in ([], {}, {"id": "301"}, {"grade": 101}, {"grade": True}, {"grade": "90"}, {"role": "owner"}, {"colour": "<b>"}, {"__class__": 1}):
            self.assertEqual(self.ask("checked", "201", "PUT", "/people/101", body)[0], 400, body)

    def test_a_grade_can_be_changed_by_the_right_teacher_only(self):
        self.assertEqual(self.ask("checked", "201", "PUT", "/people/101", {"grade": 80})[0], 200)
        self.assertEqual(self.ask("checked", "202", "PUT", "/people/101", {"grade": 80})[0], 404)

    def test_tester_notices_a_single_wrong_rule(self):
        class Slip(portal.Checked):
            may_change = staticmethod(lambda who, record, field: portal.Checked.may_change(who, record, field) or (field == "grade" and who["id"] == "202" and record["id"] == "101"))
        p = portal.Portal("checked")
        self.addCleanup(p.close)
        p.rules = Slip
        r = matrix.examine(p)
        self.assertEqual((r["too_open"], [f["count"] for f in r["findings"]]), (1, [1]))

    def test_tester_notices_a_rule_that_is_too_strict(self):
        class Strict(portal.Checked):
            may_read = staticmethod(lambda who, record: who["id"] == record["id"])
        p = portal.Portal("checked")
        self.addCleanup(p.close)
        p.rules = Strict
        self.assertGreater(matrix.examine(p)["too_strict"], 0)


if __name__ == "__main__":
    unittest.main()
