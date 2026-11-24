from __future__ import annotations

import copy
import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from agent import InvestigationAgent
from agent.cells import query_codeact
from agent.router import ModelError


EVIDENCE_ID = "E-1111111111111111"
PROBE = "r = get_result(view='pods', limit=3)\ne = r['evidence']\nprint(e['id'], e['data'], e['truncated'])"


class SequenceModel:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = []

    def chat(self, messages, schema):
        self.calls.append((copy.deepcopy(messages), copy.deepcopy(schema)))
        return json.dumps(next(self.responses))


def code(source=PROBE):
    return {"kind": "code", "code": source, "answer": ""}


def final(answer=f"MEDIUM [{EVIDENCE_ID}]"):
    return {"kind": "final", "code": "", "answer": answer}


class CodeActTests(unittest.TestCase):
    def make_agent(self, responses, tool_result=None):
        result = tool_result if tool_result is not None else {
            "status": "ok", "evidence": {"id": EVIDENCE_ID,
            "data": {"confidence": "MEDIUM", "wire": "unobserved"}, "truncated": False}}
        service = SimpleNamespace(
            config=SimpleNamespace(sandbox=SimpleNamespace(image="rr-codeact-runner:1", timeout_s=60,
                max_calls=30, max_iterations=8, output_bytes=4096)),
            call=Mock(return_value=result), audit=SimpleNamespace(record=Mock()))
        model = SequenceModel(responses)
        agent = InvestigationAgent(service, model_client=model)
        agent.state.update(run_id="run-one", question="선택한 결과의 근거를 조사해 줘")
        return agent, model, service

    @staticmethod
    def query_in_sandbox(source, run_id, relay):
        # Model code is never executed on the host; emulate only the scoped relay.
        if source != PROBE:
            raise AssertionError("Unexpected model-generated code")
        result = relay("get_result", {"run_id": run_id, "view": "pods", "limit": 3})
        return {"status": "ok", "output": json.dumps(result), "output_truncated": False}

    def test_first_final_still_fails_closed_without_executing_code(self):
        agent, model, _ = self.make_agent([final()])
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "unverified")
        self.assertEqual(result["observations"], [])
        self.assertEqual(model.calls[0][1]["properties"]["kind"]["enum"], ["code"])
        sandbox.return_value.execute.assert_not_called()

    def test_real_scoped_evidence_unlocks_final_and_documents_wrapper(self):
        agent, model, service = self.make_agent([code(), final()])
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = self.query_in_sandbox
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["message"], f"MEDIUM [{EVIDENCE_ID}]")
        self.assertEqual(model.calls[0][1]["properties"]["kind"]["enum"], ["code"])
        self.assertEqual(model.calls[1][1]["properties"]["kind"]["enum"], ["code", "final"])
        prompt = model.calls[0][0][0]["content"]
        for text in ("evidence.data", "get_result(view='pods', limit=3)", "e['id']", "e['truncated']"):
            self.assertIn(text, prompt)
        self.assertIn("there is no filters argument", prompt)
        service.call.assert_called_once_with("get_result", {"run_id": "run-one", "view": "pods", "limit": 3})
        sandbox.return_value.execute.assert_called_once()
        self.assertEqual(sandbox.call_args.kwargs["max_calls"], 30)

    def test_printed_or_prior_evidence_does_not_unlock_final(self):
        agent, model, _ = self.make_agent([code("print('MEDIUM')"), final()])
        agent.call("get_result", {"run_id": "run-one", "view": "summary"})
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.return_value = {"status": "ok", "output": f"MEDIUM [{EVIDENCE_ID}]"}
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "unverified")
        self.assertEqual(model.calls[1][1]["properties"]["kind"]["enum"], ["code"])

    def test_failed_tool_response_does_not_unlock_final(self):
        agent, model, _ = self.make_agent([code(), final()], {"status": "error", "error": "query failed"})
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = self.query_in_sandbox
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "unverified")
        self.assertEqual(model.calls[1][1]["properties"]["kind"]["enum"], ["code"])

    def test_silent_tool_error_is_sanitized_feedback_for_model_repair(self):
        bad_code = "get_result(view='summary', filters=[{'pod':'pods','remaining':'evidence'}])"
        agent, model, service = self.make_agent([code(bad_code), code(), final()])
        good_result = service.call.return_value
        service.call.side_effect = [
            {"status": "error", "error": "Unexpected keyword 'filters' at /evidence/private/case token=synthetic-token"},
            good_result]

        def silent_first_query(source, run_id, relay):
            if source == bad_code:
                relay("get_result", {"run_id": run_id, "view": "summary", "filters": [{"pod": "pods", "remaining": "evidence"}]})
                return {"status": "ok", "output": "\n\n"}
            return self.query_in_sandbox(source, run_id, relay)

        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = silent_first_query
            result = query_codeact.run(agent, None)
        feedback = model.calls[1][0][-1]["content"]
        self.assertIn("Unexpected keyword", feedback)
        self.assertIn("filters", feedback)
        self.assertIn("tool_results", feedback)
        self.assertNotIn("/evidence/private", feedback)
        self.assertNotIn("synthetic-token", feedback)
        self.assertEqual(model.calls[1][1]["properties"]["kind"]["enum"], ["code"])
        self.assertEqual(result["status"], "ok")
        self.assertEqual(service.call.call_count, 2)

    def test_tool_response_feedback_stays_inside_observation_and_message_budgets(self):
        agent, model, _ = self.make_agent([code(), final()], {"status": "error", "error": "도구실패" * 3000})

        def silent_query(source, run_id, relay):
            self.query_in_sandbox(source, run_id, relay)
            return {"status": "ok", "output": "가" * 3000, "output_truncated": True}

        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = silent_query
            result = query_codeact.run(agent, None)
        feedback = model.calls[1][0][-1]["content"]
        self.assertLessEqual(len(feedback.encode("utf-8")), 2048)
        payload = json.loads(feedback.split(": ", 1)[1])
        self.assertLessEqual(len(payload["observation"].encode("utf-8")), 1600)
        self.assertTrue(payload["observation_truncated"])
        self.assertIn("도구실패", payload["observation"])
        self.assertEqual(result["status"], "unverified")

    def test_repeated_actual_import_failure_stops_after_two_executions(self):
        generated = "import get_result, extract_iocs\nextract_iocs(summary)"
        agent, model, service = self.make_agent([code(generated), code(generated)])
        execution = {"status": "error", "output": "Traceback:\nModuleNotFoundError: No module named 'get_result'\n"}
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.return_value = execution
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "limited")
        self.assertEqual(result["reason"], "repeated_execution")
        self.assertEqual(sandbox.return_value.execute.call_count, 2)
        self.assertEqual(len(result["observations"]), 2)
        service.call.assert_not_called()
        prompt = model.calls[0][0][0]["content"]
        self.assertIn("never import them", prompt)
        self.assertIn("extract_iocs() accepts no positional arguments", prompt)
        feedback = json.loads(model.calls[1][0][-1]["content"].split(": ", 1)[1])
        self.assertEqual(feedback["trusted_execution"]["status"], "error")
        self.assertIn("predefined Python globals", feedback["trusted_guidance"])
        self.assertIn("ModuleNotFoundError", feedback["observation"])

    def test_same_code_with_new_real_tool_observations_continues(self):
        last_id = "E-3333333333333333"
        agent, model, service = self.make_agent([code(), code(), code(), final(f"MEDIUM [{last_id}]")])
        service.call.side_effect = [
            {"status": "ok", "evidence": {"id": "E-" + str(i) * 16,
             "data": {"confidence": "MEDIUM", "sequence": i}, "truncated": False}}
            for i in (1, 2, 3)]

        def silent_new_observation(source, run_id, relay):
            relay("get_result", {"run_id": run_id, "view": "pods", "limit": 3})
            return {"status": "ok", "output": "\n\n"}

        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = silent_new_observation
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["message"], f"MEDIUM [{last_id}]")
        self.assertEqual(sandbox.return_value.execute.call_count, 3)
        self.assertEqual(service.call.call_count, 3)

    def test_execution_guidance_and_escaped_observation_share_valid_json_budget(self):
        shaped = {"status": "error", "error": "host error" * 100,
                  "tool_results": [{"tool": "get_result", "result": {"status": "error", "error": '\\"\n가' * 3000}}], "output": "x" * 5000}
        message = query_codeact._feedback_message({"output_truncated": True}, shaped)
        self.assertLessEqual(len(message.encode("utf-8")), 2048)
        feedback = json.loads(message.split(": ", 1)[1])
        self.assertLessEqual(len(feedback["observation"].encode("utf-8")), 1600)
        self.assertTrue(feedback["observation_truncated"])
        self.assertEqual(feedback["trusted_execution"]["status"], "error")
        self.assertIn("extract_iocs() accepts no positional", feedback["trusted_guidance"])

    def test_invalid_citation_gets_one_bounded_repair_after_real_query(self):
        agent, model, _ = self.make_agent([code(), final(f"Confirmed HIGH [{EVIDENCE_ID}]"), final()])
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = self.query_in_sandbox
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["message"], f"MEDIUM [{EVIDENCE_ID}]")
        self.assertIn("failed evidence validation", model.calls[2][0][-1]["content"])
        self.assertLessEqual(len(model.calls[2][0]), 6)

    def test_repeated_invented_claim_remains_unverified(self):
        invented = final(f"Confirmed HIGH [{EVIDENCE_ID}]")
        agent, model, _ = self.make_agent([code(), invented, invented])
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = self.query_in_sandbox
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "unverified")
        self.assertEqual(len(model.calls), 3)

    def test_generation_budget_still_uses_utf8_bytes(self):
        agent, _, _ = self.make_agent([code("#" + "가" * 1400)])
        with patch("sandbox.host.CodeActSandbox") as sandbox, self.assertRaises(ModelError):
            query_codeact.run(agent, None)
        sandbox.return_value.execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
