"""Regression coverage for routing failures observed on the EC2 Qwen run."""
import json
import io
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock
import urllib.error

from agent.router import ModelError, OllamaClient, RouteDecision, Router
from agent.state import initial_state


class RouterRegressionTests(unittest.TestCase):
    def parse(self, **changes):
        value = {"route": "query", "mode": "fixed", "target": {}, "confidence": 0.9,
                 "ask_back": None, "view": "summary", "action": None}
        value.update(changes)
        return RouteDecision.parse(json.dumps(value))

    def test_observed_empty_pod_and_exact_no_sentinel_are_harmless(self):
        # Preserve the model's analyze choice; canonicalization must not turn
        # an incorrect route into a fabricated successful query.
        raw = {"route": "analyze", "mode": "fixed", "target": {"pod": ""},
               "confidence": 0.6, "ask_back": "no", "view": "summary", "action": "get_status"}
        encoded = json.dumps(raw)
        decision = RouteDecision.parse(encoded)
        self.assertEqual(decision.route, "analyze")
        self.assertEqual(decision.action, "get_status")
        self.assertEqual(decision.target, {})
        self.assertIsNone(decision.ask_back)
        self.assertEqual(json.loads(encoded), raw)

    def test_only_exact_observed_sentinel_is_canonicalized(self):
        for text in ("NO", "none", "null", " no ", "대상을 알려 주세요", "no, which case?"):
            with self.subTest(text=text):
                self.assertEqual(self.parse(ask_back=text).ask_back, text)

    def test_route_action_and_codeact_boundaries(self):
        for changes in ({"route": "server", "action": "get_status"},
                        {"route": "server", "mode": "codeact", "action": "server_status"},
                        {"route": "analyze", "mode": "codeact", "action": "start_analysis"},
                        {"route": "query", "action": "start_analysis"},
                        {"route": "query", "action": "get_result"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.parse(**changes)
        self.assertEqual(self.parse(mode="codeact").mode, "codeact")

    def test_omitted_selectors_do_not_weaken_rejection_of_untrusted_targets(self):
        self.assertEqual(self.parse(target={"run": "", "pod": "", "query": ""}).target, {})
        for target in ({"pod": "/etc/passwd"}, {"run": "../other"}, {"run": None},
                       {"pod": " "}, {"run": "-flag"}, {"approval": ""}):
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.parse(target=target)
        with self.assertRaises(ValueError):
            RouteDecision.parse('{"route":"query","approved":true}')

    def test_schema_restricts_route_combinations(self):
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            self.skipTest("jsonschema is supplied by the MCP SDK")
        validator = Draft202012Validator(RouteDecision.schema())
        good = {"route": "query", "mode": "fixed", "target": {}, "confidence": 0.9,
                "ask_back": None, "view": "summary", "action": None}
        self.assertTrue(validator.is_valid(good))
        for changes in ({"target": {"pod": ""}}, {"route": "server", "action": "get_status"},
                        {"route": "server", "mode": "codeact", "action": "server_status"},
                        {"action": "lookup_iocs"}, {"approval": True}):
            with self.subTest(changes=changes):
                self.assertFalse(validator.is_valid({**good, **changes}))
        self.assertTrue(validator.is_valid({**good, "route": "server", "action": "server_status"}))

    def test_prompt_contains_varied_valid_examples_without_changing_raw_answer(self):
        class Model:
            def chat(inner, messages, schema):
                inner.messages, inner.schema = messages, schema
                return '{"route":"query","view":"summary"}'
        model = Model()
        question = "선택한 분석 결과의 전체 요약(summary)을 보여줘."
        decision = Router(model).route(question, initial_state())
        self.assertEqual(decision.route, "query")
        self.assertEqual(model.messages[-1]["content"], question)
        example_users = [row["content"] for row in Router._examples() if row["role"] == "user"]
        self.assertNotIn(question, example_users)
        self.assertEqual(len(set(example_users)), len(example_users))
        for row in Router._examples():
            if row["role"] == "assistant":
                RouteDecision.parse(row["content"])


class OllamaHTTPRetryTests(unittest.TestCase):
    def setUp(self):
        self.client = OllamaClient(SimpleNamespace(name="qwen3:0.6b", host="http://127.0.0.1:11434",
                                                   temperature=0, num_ctx=8192))
        self.client.opener = MagicMock()

    def http_error(self, code):
        return urllib.error.HTTPError(self.client.url, code, "private-error-reason", {},
                                      io.BytesIO(b"private-error-body"))

    def response(self, data=b'{"message":{"content":"actual model answer"}}'):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = data
        return response

    def test_default_and_configured_timeouts_are_forwarded(self):
        self.client.opener.open.return_value = self.response()
        self.client.chat([])
        self.assertEqual(self.client.opener.open.call_args.kwargs["timeout"], 90)
        for timeout in (1, 180, 300):
            with self.subTest(timeout=timeout):
                config = SimpleNamespace(**vars(self.client.config), timeout_s=timeout)
                client = OllamaClient(config)
                client.opener = MagicMock()
                client.opener.open.return_value = self.response()
                self.assertEqual(client.chat([]), "actual model answer")
                self.assertEqual(client.opener.open.call_args.kwargs["timeout"], timeout)

    def test_invalid_timeout_types_and_bounds_are_rejected(self):
        for timeout in (True, False, 0, -1, 301, 1.5, "180", None):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                OllamaClient(SimpleNamespace(timeout_s=timeout))

    def test_retry_500_once_then_return_actual_response(self):
        for status in (500, 502, 503, 504):
            with self.subTest(status=status):
                self.client.opener.reset_mock()
                error = self.http_error(status)
                self.client.opener.open.side_effect = [error, self.response()]
                self.assertEqual(self.client.chat([]), "actual model answer")
                self.assertEqual(self.client.opener.open.call_count, 2)
                first, second = self.client.opener.open.call_args_list
                self.assertEqual(first.args[0].data, second.args[0].data)
                self.assertTrue(error.fp.closed)

    def test_repeated_500_stops_after_two_attempts_without_body_or_reason(self):
        self.client.opener.open.side_effect = [self.http_error(500), self.http_error(500)]
        with self.assertRaises(ModelError) as caught:
            self.client.chat([])
        self.assertEqual(self.client.opener.open.call_count, 2)
        self.assertIn("HTTP 500", str(caught.exception))
        self.assertNotIn("private", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_400_is_not_retried(self):
        self.client.opener.open.side_effect = self.http_error(400)
        with self.assertRaisesRegex(ModelError, "HTTP 400"):
            self.client.chat([])
        self.assertEqual(self.client.opener.open.call_count, 1)

    def test_success_invalid_json_and_non_transient_5xx_are_not_retried(self):
        self.client.opener.open.side_effect = None
        self.client.opener.open.return_value = self.response()
        self.assertEqual(self.client.chat([]), "actual model answer")
        self.assertEqual(self.client.opener.open.call_count, 1)
        self.client.opener.reset_mock()
        self.client.opener.open.return_value = self.response(b"not json")
        with self.assertRaises(ModelError):
            self.client.chat([])
        self.assertEqual(self.client.opener.open.call_count, 1)
        self.client.opener.reset_mock()
        self.client.opener.open.side_effect = self.http_error(501)
        with self.assertRaisesRegex(ModelError, "HTTP 501"):
            self.client.chat([])
        self.assertEqual(self.client.opener.open.call_count, 1)

    def test_response_sizes_and_timings_are_kept_without_content(self):
        self.client.opener.open.return_value = self.response(
            b'{"message":{"content":"private answer"},"prompt_eval_count":812,"prompt_eval_duration":4000000000,'
            b'"eval_count":40,"total_duration":6000000000,"context":[1,2,3]}')
        self.client.chat([])
        self.assertEqual(self.client.last_stats, {"prompt_eval_count": 812, "prompt_eval_duration": 4000000000,
                                                  "eval_count": 40, "total_duration": 6000000000})
        self.assertNotIn("private", json.dumps(self.client.last_stats))


class RouterEvaluationTests(unittest.TestCase):
    def setUp(self):
        import importlib.util
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("evaluate_router", root / "scripts" / "evaluate_router.py")
        self.ev = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.ev)
        self.corpus = json.loads((root / "tests" / "router_questions.json").read_text(encoding="utf-8"))

    def test_expected_fields_match_as_subsets_and_sets(self):
        m = self.ev._matches
        self.assertTrue(m({"route": "query", "mode": "fixed"}, {"route": "query"}))
        self.assertTrue(m({"mentions": {"case": "manual", "run": "x"}}, {"mentions": {"case": "manual"}}))
        self.assertFalse(m({"mentions": {"case": "worker-a"}}, {"mentions": {"case": "manual"}}))
        self.assertTrue(m({"refs": ["#2", "#1"]}, {"refs": ["#1", "#2"]}))
        self.assertFalse(m({"refs": ["#1"]}, {"refs": ["#2"]}))
        # A router without the field is scored as wrong, not skipped.
        self.assertFalse(m({"route": "query"}, {"scope": "off"}))
        self.assertFalse(m({"target": {"case": "manual"}}, {"mentions": {"case": "manual"}}))

    def test_corpus_ids_groups_and_offline_run(self):
        ids = [q["id"] for q in self.corpus["questions"]]
        self.assertEqual(len(ids), len(set(ids)))
        metrics, rows = self.ev.evaluate(Router(offline=True), self.corpus, threshold=0.6)
        self.assertEqual(metrics["questions"], len(ids))
        self.assertEqual(sum(g["questions"] for g in metrics["by_group"].values()), len(ids))
        self.assertTrue({"F", "N", "V", "X", "G"} <= set(metrics["by_group"]))
        self.assertEqual(metrics["errors"], 0)


if __name__ == "__main__":
    unittest.main()
