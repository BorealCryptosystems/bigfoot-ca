# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0

from contextlib import redirect_stdout
import io
import json
import unittest

from issuer_sql import CA, failure_summary, fault_cases, require_results


class IssuerSQLResults(unittest.TestCase):
    def test_failure_reports_only_expected_tests_and_known_locations(self):
        name = "TestIssuerSharedBootstrap/postgresql"
        lines = [
            {"Action": "output", "Test": name, "Output": "    issuer_test.go:71: private text"},
            {"Action": "output", "Test": name, "Output": "Error Trace: /private/issuer_test.go:99\n"},
            {"Action": "output", "Test": name, "Output": "private_test.go:71: private text"},
            {"Action": "fail", "Test": name + "/private"},
            {"Action": "fail", "Test": name},
        ]
        raw = b"private\n\xff\n" + b"\n".join(json.dumps(event).encode() for event in lines)
        self.assertEqual(failure_summary({name}, raw, {"issuer_test.go"}),
                         name + " @issuer_test.go:71,issuer_test.go:99")
        self.assertEqual(failure_summary({name}, b"private\n[]\n{}", set()), "no named test failure")

    def test_guided_sql_cases(self):
        self.assertEqual(CA["GuidedSameDNSQL"], ())
        self.assertEqual(CA["GuidedRetirementSQL"], ("restart",))

    def test_required_child(self):
        parent = "TestIssuerPlanInterruptions/mysql"
        child = parent + "/plan-pinned-before-response"
        expected = {parent, child}
        passed = json.dumps({"Action": "pass", "Test": parent})
        with self.assertRaisesRegex(SystemExit, "required SQL results absent"):
            require_results("mysql", expected, passed)
        complete = passed + "\n" + json.dumps({"Action": "pass", "Test": child})
        require_results("mysql", expected, complete)
        with self.assertRaisesRegex(SystemExit, "SQL test skipped"):
            require_results("mysql", expected, complete + '\n{"Action":"skip"}')

    def test_token_result_is_additional(self):
        output = io.StringIO()
        with redirect_stdout(output):
            ordinary = fault_cases("mysql", {})
        self.assertIn("NOT RUN mysql TestIssuerTokenLostResult", output.getvalue())
        with_token = fault_cases("mysql", {"BIGFOOT_PKCS11_TEST_MODULE": "enabled"})
        self.assertEqual(with_token, {**ordinary, "TestIssuerTokenLostResult": ()})
        self.assertNotIn("TestIssuerTokenLostResult", ordinary)
        self.assertIn("lost-result", ordinary["TestIssuerSharedTransport"])
