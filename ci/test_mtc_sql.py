# Copyright 2027 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0

from contextlib import ExitStack
import json
import unittest

from issuer_sql import require_results
from mtc_sql import ROOTS, domains, required


class MTCSelectorTests(unittest.TestCase):
    def test_invalid_selection_precedes_fixture_start(self):
        with ExitStack() as stack, self.assertRaises(ValueError):
            domains(stack, "TestMTC.*")

    def test_no_root_or_engine_can_be_omitted(self):
        self.assertEqual(len(ROOTS), len(set(ROOTS)))
        self.assertEqual(len(ROOTS), 13)
        for root in ROOTS:
            with self.subTest(root=root):
                names = required(root)
                for name in (root, root + "/postgresql", root + "/mysql"):
                    self.assertIn(name, names)
                self.check_evidence(names)

    def test_lookup_needs_all_scenarios(self):
        root = "TestMTCSharedLookupAcrossAppend"
        names = required(root)
        for driver in ("mysql", "postgresql"):
            for case in ("absent", "concurrent-append", "orphan-payload"):
                self.assertIn("/".join((root, driver, case)), names)

    def test_real_services_need_rejections_and_recovery(self):
        root = "TestCAStartsMTCSQLFromConfigurationWithRealServices"
        names = required(root)
        for driver in ("mysql", "postgresql"):
            prefix = root + "/" + driver + "/"
            self.assertEqual(sum(name.startswith(prefix) for name in names), 10)
            for case in ("expired_certificate", "wrong_CA_ID", "v3_single-log_saturation_and_recovery"):
                self.assertIn(prefix + case, names)

    def check_evidence(self, names):
        rows = {name: json.dumps({"Action": "pass", "Test": name}) for name in names}
        require_results("mtc", names, "\n".join(rows.values()))
        for name in names:
            rest = [line for other, line in rows.items() if name != other]
            with self.assertRaisesRegex(SystemExit, "absent"):
                require_results("mtc", names, "\n".join(rest))
            with self.assertRaisesRegex(SystemExit, "skipped"):
                rest.append(json.dumps({"Action": "skip", "Test": name}))
                require_results("mtc", names, "\n".join(rest))
