"""Answer node: every result ends here; fixed text for obvious shapes, checked model text otherwise."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock

from agent import InvestigationAgent
from agent.approve import approval_prompt
from agent.presentation import render_ioc_items, render_iocs
from agent.router import ModelError, OllamaClient

EVIDENCE = {"id": "E-0123456789abcdef", "view": "sessions", "truncated": False,
            "data": [{"session_id": "sess:20:core", "host_pid": 1624, "confidence": "MEDIUM"}]}


class FakeService:
    def __init__(self, cases=None):
        self.calls = []
        self.cases = cases if cases is not None else [
            {"case_id": "drive-t1190-20261126", "available": True, "nodes": 1, "pod_dumps": 2},
            {"case_id": "drive-t1190-manual-20261126", "available": True, "nodes": 1, "pod_dumps": 2}]
        self.config = SimpleNamespace(
            model=SimpleNamespace(name="gpt-oss:20b", host="http://127.0.0.1:11434", temperature=0,
                                  num_ctx=8192, confidence_threshold=0.6),
            limits=SimpleNamespace(approval_ttl_s=300),
            sandbox=SimpleNamespace(image="rr-codeact-runner:1", timeout_s=60, max_calls=30,
                                    max_iterations=8, output_bytes=4096))
        self.errors = {}

    def call(self, name, args):
        self.calls.append((name, args))
        if name in self.errors:
            return {"status": "error", "error": self.errors[name]}
        if name == "list_dumps":
            return {"status": "ok", "cases": self.cases}
        if name == "get_result":
            return {"status": "ok", "evidence": EVIDENCE}
        if name == "check_case":
            return {"status": "ok", "case_id": args["case_id"], "check": {}}
        if name == "start_analysis":
            return {"status": "approval_required", "approval": {"id": "one", "action": name,
                    "details": {"case_id": args["case_id"], "check": {"status": "ok"}, "verify_hashes": False}}}
        return {"status": "ok"}

    def approve(self, approval_id, approved):
        return {"status": "started", "run_id": "drive-1", "case_id": "drive"} if approved else {"status": "denied"}


class FakeModel:
    def __init__(self, answers):
        self.answers = list(answers)
        self.messages = []

    def chat(self, messages, schema=None):
        self.messages.append(messages)
        value = self.answers.pop(0)
        if isinstance(value, Exception):
            raise value
        return value


def route(**value):
    base = {"route": "query", "mode": "fixed", "target": {}, "confidence": 0.9, "ask_back": None,
            "view": "summary", "action": None}
    base.update(value)
    return json.dumps(base)


class AnswerNodeTests(unittest.TestCase):
    def agent(self, answers, service=None):
        self.service = service or FakeService()
        self.model = FakeModel(answers)
        return InvestigationAgent(self.service, model_client=self.model)

    def test_graph_has_router_and_answer_as_common_nodes(self):
        agent = self.agent([])
        if agent._graph is None:
            self.skipTest("LangGraph dependency is not installed")
        self.assertIn("answer", set(agent._graph.get_graph().nodes))

    def test_obvious_inventory_is_fixed_text_without_model_writing(self):
        agent = self.agent([route(route="server", action="list_dumps")])
        result = agent.handle("지금 덤프 뭐 있어")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertIn("drive-t1190-manual-20261126", result["message"])
        self.assertEqual(len(self.model.messages), 1)  # router only

    def test_query_answer_is_model_written_and_keeps_observation_note(self):
        text = "세션 조회에서 host_pid 1624의 session_id sess:20:core가 MEDIUM으로 기록돼 있습니다 [E-0123456789abcdef]"
        agent = self.agent([route(view="sessions"), text])
        agent.handle("/use drive-1")
        result = agent.handle("세션 뭐 나왔어?")
        self.assertEqual(result["answer_node"], "model")
        self.assertTrue(result["message"].startswith(text))
        self.assertIn("인과관계", result["message"])

    def test_invented_numbers_ids_or_claims_fall_back_to_fields(self):
        for bad in ("세션 3개가 확인됐습니다 [E-0123456789abcdef]",          # number not in result
                    "host_pid 1624 세션이 있습니다 [E-ffffffffffffffff]",    # unknown evidence id
                    "host_pid 1624 세션은 악성으로 확정됐습니다 [E-0123456789abcdef]",  # claim not in data
                    "host_pid 1624 세션이 HIGH입니다 [E-0123456789abcdef]",   # verdict not in data
                    "host_pid 1624 세션이 있습니다"):                          # missing citation
            with self.subTest(bad=bad):
                agent = self.agent([route(view="sessions"), bad])
                agent.handle("/use drive-1")
                result = agent.handle("세션 뭐 나왔어?")
                self.assertEqual(result["answer_node"], "fixed")
                self.assertIn('session_id: "sess:20:core"', result["message"])

    def test_model_failure_while_writing_falls_back(self):
        agent = self.agent([route(view="sessions"), ModelError("slow", code="timeout")])
        agent.handle("/use drive-1")
        result = agent.handle("세션 뭐 나왔어?")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertIn("host_pid: 1624", result["message"])

    def test_unknown_case_error_names_the_case_and_next_step(self):
        service = FakeService()
        service.errors["check_case"] = "[Errno 2] No such file or directory: '[LOCAL_PATH]/manual'"
        agent = self.agent([route(route="analyze", action="start_analysis", target={"case": "manual"})], service)
        result = agent.handle("그럼 manual 이거 분석 좀 해보자")
        self.assertEqual(result["status"], "error")
        self.assertIn("'manual' 덤프를 찾을 수 없습니다", result["message"])
        self.assertIn("덤프 목록", result["message"])
        self.assertNotIn("조회 실패", result["message"])

    def test_query_error_keeps_absence_caveat(self):
        service = FakeService()
        service.errors["get_result"] = "Run has no analysis.db"
        agent = self.agent([route(view="pods")], service)
        agent.handle("/use drive-1")
        result = agent.handle("파드 목록")
        self.assertIn("'drive-1'에 analysis.db가 없습니다", result["message"])
        self.assertIn("'결과 없음'으로 판단하면 안 됩니다", result["message"])

    def test_model_errors_use_fixed_text_and_never_call_the_model_again(self):
        agent = self.agent([ModelError("x", code="timeout")])
        result = agent.handle("파드 목록")
        self.assertEqual(result["status"], "error")
        self.assertIn("시간 안에", result["message"])
        self.assertEqual(len(self.model.messages), 1)

    def test_unknown_error_is_explained_by_model_or_shows_reason(self):
        service = FakeService()
        service.errors["list_dumps"] = "rrudrok exited with status 3"
        agent = self.agent([route(route="server", action="list_dumps"), "rrudrok이 상태 코드 3으로 끝나 목록을 읽지 못했습니다."], service)
        result = agent.handle("덤프 목록")
        self.assertEqual(result["answer_node"], "model")
        self.assertIn("상태 코드 3", result["message"])
        agent = self.agent([route(route="server", action="list_dumps"), "목록 조회에 성공했습니다."], service)
        result = agent.handle("덤프 목록")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertIn("rrudrok exited with status 3", result["message"])

    def test_offline_never_uses_model_and_errors_show_reason(self):
        service = FakeService()
        service.errors["list_dumps"] = "rrudrok exited with status 3"
        agent = InvestigationAgent(service, offline=True)
        result = agent.handle("덤프 목록")
        self.assertIn("원인: rrudrok exited with status 3", result["message"])

    def test_missing_case_lists_registered_names_instead_of_example(self):
        agent = self.agent([route(route="analyze", action="start_analysis")])
        result = agent.handle("분석 돌려 줘")
        self.assertEqual(result["status"], "clarification")
        self.assertIn("drive-t1190-20261126, drive-t1190-manual-20261126", result["message"])
        self.assertNotIn("worker-a", result["message"])
        one = FakeService(cases=[{"case_id": "lab-a", "available": True}])
        agent = self.agent([route(route="analyze", action="start_analysis")], one)
        self.assertIn("lab-a 하나", agent.handle("분석 돌려 줘")["message"])
        none = FakeService(cases=[])
        agent = self.agent([route(route="analyze", action="start_analysis")], none)
        self.assertIn("분석할 수 있는 덤프가 없습니다", agent.handle("분석 돌려 줘")["message"])

    def test_approval_is_korean_text_and_resume_passes_answer_node(self):
        agent = self.agent([route(route="analyze", action="start_analysis")])
        agent.handle("/case drive-t1190-manual-20261126")
        result = agent.handle("분석 시작해")
        self.assertEqual(result["status"], "approval_required")
        self.assertIn("[승인 필요] 새 분석을 시작합니다", result["message"])
        self.assertIn("drive-t1190-manual-20261126", result["message"])
        self.assertIn("300초", result["message"])
        self.assertNotIn("{", result["message"])
        resumed = agent.resume_approval(True)
        self.assertEqual(resumed["answer_node"], "fixed")
        self.assertIn("drive-1", resumed["message"])


class ApprovalPromptTests(unittest.TestCase):
    def test_each_action_says_what_happens_without_json(self):
        ioc = approval_prompt({"action": "lookup_iocs", "details": {"items": [
            {"type": "ip", "value": "8.8.8.8"}, {"type": "sha256", "value": "a" * 64}]}})
        self.assertIn("공개 지표 2개", ioc)
        self.assertIn("IP 1개: 8.8.8.8", ioc)
        self.assertIn("덤프 원본이나 파일은 보내지 않습니다", ioc)
        cleanup = approval_prompt({"action": "cleanup", "details": {"target": "reports", "bytes": 3 * 1024 ** 2,
                                   "files": [{"name": "a.pdf"}, {"name": "b.pdf"}]}})
        self.assertIn("보고서 2개(3.0 MiB)", cleanup)
        self.assertIn("복구할 수 있는", cleanup)
        for text in (ioc, cleanup):
            self.assertNotIn("{", text)

    def test_unknown_action_and_untrusted_names_are_not_echoed(self):
        text = approval_prompt({"action": "../../evil", "details": {"case_id": "/data/x"}})
        self.assertIn("(이름 확인 불가)", text)
        self.assertNotIn("/data/x", text)


class IOCPresentationTests(unittest.TestCase):
    def test_reputation_numbers_come_from_service_fields(self):
        text = render_iocs([
            {"provider": "virustotal", "item": {"type": "ip", "value": "203.0.113.7"}, "status": "ok",
             "data": {"last_analysis_stats": {"malicious": 12, "suspicious": 1, "harmless": 50, "undetected": 7}, "country": "NL"}},
            {"provider": "virustotal", "item": {"type": "sha256", "value": "b" * 64}, "status": "not_found"},
            {"provider": "virustotal", "item": {"type": "domain", "value": "evil.test"}, "status": "unavailable"}])
        self.assertIn("203.0.113.7 (IP) · VirusTotal: 악성 12 · 의심 1 · 정상 50 · 미탐지 7 · NL", text)
        self.assertIn("기록 없음", text)
        self.assertIn("API 키가 설정되지 않아", text)
        self.assertIn("침해를 입증하지 않습니다", text)

    def test_extracted_items_are_marked_as_not_sent(self):
        text = render_ioc_items([{"type": "ip", "value": "203.0.113.7", "evidence_ids": ["E-1", "E-2"]}])
        self.assertIn("아직 외부로 보내지 않았습니다", text)
        self.assertIn("IP: 203.0.113.7 (근거 2건)", text)
        self.assertIn("공개 지표가 없습니다", render_ioc_items([]))


class KeepAliveTests(unittest.TestCase):
    def client(self, **extra):
        config = SimpleNamespace(name="gpt-oss:20b", host="http://127.0.0.1:11434", temperature=0,
                                 num_ctx=8192, timeout_s=180, **extra)
        client = OllamaClient(config)
        client.opener = MagicMock()
        return client

    def test_requests_keep_model_loaded(self):
        client = self.client()
        response = MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(
            {"response": "ok", "done": True, "done_reason": "stop"}).encode()
        client.opener.open.return_value = response
        client.chat([{"role": "user", "content": "hi"}])
        self.assertEqual(json.loads(client.opener.open.call_args.args[0].data)["keep_alive"], -1)
        self.assertEqual(self.client(keep_alive="30m").keep_alive, "30m")
        with self.assertRaises(ValueError):
            self.client(keep_alive="forever")

    def test_warm_loads_without_generating_and_never_raises(self):
        client = self.client()
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'{"model":"gpt-oss:20b","done":true}'
        client.opener.open.return_value = response
        self.assertTrue(client.warm())
        request = client.opener.open.call_args.args[0]
        payload = json.loads(request.data)
        self.assertTrue(request.full_url.endswith("/api/generate"))
        self.assertEqual(payload["prompt"], "")
        self.assertEqual(payload["keep_alive"], -1)
        client.opener.open.side_effect = OSError("down")
        self.assertFalse(client.warm())


if __name__ == "__main__":
    unittest.main()
