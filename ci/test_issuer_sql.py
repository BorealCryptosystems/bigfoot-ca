# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0

from contextlib import redirect_stdout
import io
import json
import unittest

from issuer_sql import fault_cases, require_results


class IssuerSQLResults(unittest.TestCase):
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
