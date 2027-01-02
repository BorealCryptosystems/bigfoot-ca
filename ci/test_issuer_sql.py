# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0

import ast
from contextlib import redirect_stdout
import inspect
import io
import json
import unittest

from issuer_sql import (CA, failure_summary, fault_cases, local_interruptions,
                        local_required, main, registry_cases, require_results)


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

    def test_http_failure_reports_only_bounded_status_fields(self):
        name = "TestIssuerSharedTransport/postgresql/lag"
        source = "issuer_transition_client_test.go"
        prefix = f"    {source}:105: issuer HTTP "
        status = "expected=403 got=503 phase=synchronize"
        for message, suffix in [(status + "\n", " " + status), (status + " private", ""),
                                ("expected=403 got=999 phase=response", ""),
                                ("expected=403 got=503 phase=private", "")]:
            events = [{"Action": "output", "Test": name, "Output": prefix + message},
                      {"Action": "fail", "Test": name}]
            raw = b"\n".join(json.dumps(event).encode() for event in events)
            self.assertEqual(failure_summary({name}, raw, {source}), name + f" @{source}:105" + suffix)

    def test_child_failure_keeps_only_a_known_source_location(self):
        name = "TestIssuerSharedTransport/postgresql/lost-result"
        messages = [
            '   actual  : "child-test-failure:issuer_test.go:42"\n',
            '   actual  : "child-test-failure:unknown_test.go:41"',
            '   actual  : "child-test-failure:issuer_test.go:40" private',
            '   actual  : "child-test-failure:/private/issuer_test.go:39"',
        ]
        events = [{"Action": "output", "Test": name, "Output": msg} for msg in messages]
        events.append({"Action": "fail", "Test": name})
        raw = b"\n".join(json.dumps(event).encode() for event in events)
        self.assertEqual(failure_summary({name}, raw, {"issuer_test.go"}),
                         name + " @issuer_test.go:42")

    def test_nosql_contracts_require_both_live_drivers(self):
        tests = {"TestMySQL", "TestPostgreSQL"}
        for name in tests:
            other = (tests - {name}).pop()
            one = json.dumps({"Action": "pass", "Test": other})
            with self.assertRaisesRegex(SystemExit, "required SQL results absent"):
                require_results("nosql", tests, one)
            skipped = json.dumps({"Action": "skip", "Test": name})
            with self.assertRaisesRegex(SystemExit, "SQL test skipped"):
                require_results("nosql", tests, one + "\n" + skipped)

    def test_guided_sql_cases(self):
        self.assertEqual(CA["GuidedSameDNSQL"], ())
        self.assertEqual(CA["GuidedRetirementSQL"], ("restart",))

    def test_local_interruptions_required_once_before_sql(self):
        root, required = local_required()
        self.assertEqual(root, "TestIssuerLocalWriteInterruptions")
        self.assertEqual(len(required), 17)
        for store in ("bbolt", "badgerv1", "badgerv2"):
            for cut in ("csr-signing", "csr-signed", "csr-persisted"):
                self.assertIn(f"{root}/{store}/{cut}", required)
        for cut in ("key-before-generation", "key-generated", "key-file-created", "key-file-synced",
                    "replace-created", "replace-synced", "replace-renamed"):
            self.assertIn(f"{root}/{cut}", required)
        body = ast.parse(inspect.getsource(main)).body[0].body
        calls = [i for i, stmt in enumerate(body)
                 if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                 and isinstance(stmt.value.func, ast.Name) and stmt.value.func.id == "local_interruptions"]
        self.assertEqual(len(calls), 1)
        self.assertLess(calls[0], next(i for i, stmt in enumerate(body) if isinstance(stmt, ast.For)))

    def test_local_selection_and_graph_reach_the_runner(self):
        # Check the actual wiring, not just the inventory returned by the helper.
        body = ast.parse(inspect.getsource(local_interruptions)).body[0].body
        selected, checked, executed = (
            ast.parse(statement).body[0] for statement in (
                "root, required = local_required()",
                'check_graph(run("certificates", env, "list", "-deps", "-test", "-f", GRAPH, "./ca"), "full")',
                'exercise_required("local", env, "./ca", [root, "TestRoutedPopulationRecovery"], required | {"TestRoutedPopulationRecovery"})',
            )
        )
        statements = [ast.dump(stmt) for stmt in body]
        for stmt in (selected, checked, executed):
            self.assertEqual(statements.count(ast.dump(stmt)), 1, ast.unparse(stmt))
        run_index = statements.index(ast.dump(executed))
        self.assertLess(statements.index(ast.dump(selected)), run_index)
        self.assertLess(statements.index(ast.dump(checked)), run_index)

    def test_shared_enrollment_evidence(self):
        root = "TestSharedEnrollmentProcesses"
        cases = registry_cases()
        self.assertIn("TestIssuerLargeRevisionSQL", cases)
        self.assertEqual(set(cases[root]), {"interrupted=false", "interrupted=true",
                                           "competing-dn", "competing-import", "authority", "simultaneous-csr"})
        self.assertIn('exercise(engine, env, "./db/registry", registry_cases())', inspect.getsource(main))
        for engine in ("postgresql", "mysql"):
            required = {root, f"{root}/{engine}"} | {f"{root}/{engine}/{s}" for s in cases[root]}
            for missing in required:
                output = "\n".join(json.dumps({"Action": "pass", "Test": t}) for t in required - {missing})
                with self.assertRaisesRegex(SystemExit, "required SQL results absent"):
                    require_results(engine, required, output)
                skipped = json.dumps({"Action": "skip", "Test": missing})
                with self.assertRaisesRegex(SystemExit, "SQL test skipped"):
                    require_results(engine, required, output + "\n" + skipped)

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
        self.assertIn("lost-before-signature", ordinary["TestIssuerSharedTransport"])
        self.assertIn("lost-result", ordinary["TestIssuerSharedTransport"])
        self.assertEqual(ordinary["TestIssuerConcurrentApplySQL"], ("restart", "rollback"))
        cuts = ordinary["TestIssuerWriteInterruptionsSQL"]
        self.assertEqual(len(set(cuts)), 20)
        for point in ("csr-stored", "import-stored", "intent-written", "publication-checked",
                      "plan-before-activation", "restart", "rollback"):
            self.assertIn(point, cuts)
