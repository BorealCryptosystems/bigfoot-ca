# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0

import json
import unittest

from qualification import CA, ROOT, SQL, collect, verify


def stream(package, cases):
    def event(action, name=""):
        return json.dumps(dict(Action=action, Package=package, Test=name))

    yield event("start")
    for name, result in cases:
        yield event("run", name)
        if result:
            yield event(result, name)
    yield event("pass")


class Outcomes(unittest.TestCase):
    def setUp(self):
        self.inventory = collect(stream("_/tmp/src/ci/e2e", [("TestHTTPBindings", "pass")]), "tree")
        self.cases = []
        for (pkg, test), children in SQL.items():
            self.inventory["sources"].append([test, pkg])
            self.inventory["operations"].append(["binding"] * 7 + [test])
            self.cases.append((test, "pass"))
            self.cases.extend((test + "/" + child, "pass") for child in children)

    def result(self, cases, package=ROOT + CA):
        return verify(self.inventory, [collect(stream(package, cases), "tree")])

    def test_complete(self):
        self.assertEqual(self.result(self.cases)["result"], "PASS")

    def test_missing_or_skipped_child_invalidates_parent(self):
        for index, (name, _) in enumerate(self.cases):
            if "/" not in name:
                continue
            for result in ["skip", "fail", None, "missing"]:
                with self.subTest(name=name, result=result):
                    cases = self.cases.copy()
                    if result == "missing":
                        cases.pop(index)
                    else:
                        cases[index] = (name, result)
                    report = self.result(cases)
                    self.assertEqual(report["result"], "FAIL")
                    self.assertIn("INCOMPLETE", [row[-1] for row in report["operations"]])

    def test_duplicate_or_wrong_package(self):
        self.assertEqual(self.result(self.cases, ROOT + "cli")["result"], "FAIL")
        with self.assertRaises(ValueError):
            self.result(self.cases * 2)
        with self.assertRaises(ValueError):
            verify(self.inventory, [collect(stream(ROOT + CA, self.cases), "other")])

    def test_absent_package_cannot_certify_a_case(self):
        run = collect(stream(ROOT + CA, self.cases), "tree")
        run["states"] = [entry for entry in run["states"] if entry[1]]
        with self.assertRaises(ValueError):
            verify(self.inventory, [run])

    def test_loss_of_package_trailer(self):
        lines = list(stream(ROOT + CA, self.cases))
        run = collect(lines[:-1], "tree")
        self.assertEqual(verify(self.inventory, [run])["result"], "FAIL")
        with self.assertRaises(ValueError):
            collect(lines[1:], "tree")

    def test_reject_unknown_inventory_and_unexpected_skip(self):
        self.assertEqual(self.result(self.cases + [(self.cases[0][0] + "/extra", "skip")])["result"], "FAIL")
        self.inventory["operations"].append(["binding"] * 7 + ["TestUnmapped"])
        with self.assertRaises(ValueError):
            self.result(self.cases)


if __name__ == "__main__":
    unittest.main()
