"""12-03: the model plans by meaning; code checks the plan, it does not replace it."""
import unittest

from agent.answer import first_line
from agent.cells.query import ground, parse_plan
from agent.memo import _plan_screens
from agent.query_answer import _unexplained


def plan(*screens, **extra):
    import json
    return parse_plan(json.dumps({"need": "show", "screens": list(screens), **extra}), combined=True)


class KeepTheModelPlanTests(unittest.TestCase):
    def test_a_kind_said_in_other_words_stays(self):
        grounded = ground(plan({"view": "processes", "kind": "exited_slab"}), "이미 죽은 프로세스들 보여줘")
        self.assertEqual(grounded["screens"], [{"view": "processes", "kind": "exited_slab"}])
        grounded = ground(plan({"view": "sockets", "option": ["filters"]}), "패킷 필터 걸린 소켓 있어?")
        self.assertEqual(grounded["screens"], [{"view": "sockets", "option": ["filters"]}])

    def test_a_condition_carried_from_the_previous_question_is_dropped(self):
        previous = [{"view": "drift", "kind": "memfd_fileless"}]
        grounded = ground(plan({"view": "drift", "kind": "memfd_fileless"}), "변조 흔적 보여 줘", previous=previous)
        self.assertEqual(grounded["screens"], [{"view": "drift"}])
        self.assertIn("직전 질문의 조건", grounded["adjusted"][0])
        # The same kind asked again in this question stays.
        grounded = ground(plan({"view": "drift", "kind": "memfd_fileless"}), "memfd 흔적 다시 보여 줘", previous=previous)
        self.assertEqual(grounded["screens"], [{"view": "drift", "kind": "memfd_fileless"}])
        previous = [{"view": "secrets", "option": ["cross_pod"]}]
        grounded = ground(plan({"view": "secrets", "option": ["cross_pod"]}), "비밀정보 보여 줘", previous=previous)
        self.assertEqual(grounded["screens"], [{"view": "secrets"}])

    def test_the_whole_list_drops_an_unnamed_kind(self):
        grounded = ground(plan({"view": "drift", "kind": "memfd_fileless"}), "변조 흔적 전체 보여 줘")
        self.assertEqual(grounded["screens"], [{"view": "drift"}])

    def test_an_invented_search_word_or_process_is_dropped(self):
        grounded = ground(plan({"view": "activities", "kind": "connect", "query": "10.9.9.9"}), "누가 접속했어?")
        self.assertEqual(grounded["screens"], [{"view": "activities", "kind": "connect"}])
        grounded = ground(plan({"view": "open-files", "process": "xmrig"}), "열린 파일 보여 줘")
        self.assertEqual(grounded["screens"], [{"view": "open-files"}])
        grounded = ground(plan({"view": "open-files", "process": "pkt-observer"}), "pkt-observer가 열어둔 fd 목록")
        self.assertEqual(grounded["screens"], [{"view": "open-files", "process_comm": "pkt-observer"}])

    def test_a_port_in_other_words_and_a_pid_are_told_apart(self):
        self.assertEqual(ground(plan({"view": "sockets", "query": "3306"}), "mysql 포트(3306) 연결 보여줘")["screens"],
                         [{"view": "sockets", "query": "3306"}])
        self.assertEqual(ground(plan({"view": "sockets", "query": "4042"}), "PID 4042 소켓 보여 줘")["screens"],
                         [{"view": "sockets"}])

    def test_ask_and_compare_are_parsed(self):
        parsed = plan({"view": "sessions"}, ask="count", compare="S0")
        self.assertEqual((parsed["ask"], parsed["compare"]), ("count", "S0"))
        with self.assertRaises(ValueError):
            plan({"view": "sessions"}, compare="../S0")

    def test_the_memo_keeps_only_the_conditions(self):
        kept = _plan_screens([{"view": "drift", "kind": "memfd_fileless", "query": "/tmp", "option": ["unlinked"],
                               "where": {"x": 1}}, "bad"])
        self.assertEqual(kept, [{"view": "drift", "kind": "memfd_fileless", "query": "/tmp", "option": ["unlinked"]}])


class FirstLineTests(unittest.TestCase):
    def env(self, total, rows=(), view="processes", **digest):
        return {"id": "E-0123456789abcdef", "view": view, "data": list(rows),
                "digest": {"total": total, "shown": len(rows), **digest}}

    def test_existence_and_count(self):
        rows = [{"host_pid": 11, "comm": "helper", "lifecycle": "exited_slab"}]
        result = {"status": "ok", "evidence": self.env(1, rows)}
        text = first_line("helper 프로세스 있어?", {"ask": "exists"}, result)
        self.assertTrue(text.startswith("네, 프로세스 1건 있습니다."))
        self.assertIn("helper", text)
        self.assertIn("종료됨", text)
        self.assertEqual(first_line("프로세스 몇 개야?", None, {"status": "ok", "evidence": self.env(2)}),
                         "프로세스 2건입니다.")
        self.assertEqual(first_line("nginx 있어?", {"ask": "exists"}, {"status": "ok", "evidence": self.env(0)}),
                         "아니요, 이 조건으로 확인된 항목이 없습니다.")

    def test_a_partial_result_is_not_an_absence(self):
        text = first_line("nginx 있어?", {"ask": "exists"},
                          {"status": "limited", "evidence": self.env(0, partial=True)})
        self.assertIn("단정할 수 없습니다", text)
        self.assertEqual(first_line("몇 개야?", {"ask": "count"}, {"status": "ok", "evidence": self.env(7, partial=True)}),
                         "프로세스 7건 이상입니다.")

    def test_no_line_for_lists_or_a_model_conclusion(self):
        self.assertIsNone(first_line("프로세스 보여 줘", {"ask": "list"}, {"status": "ok", "evidence": self.env(2)}))
        self.assertIsNone(first_line("있어?", {"ask": "exists"},
                                     {"status": "ok", "evidence": self.env(2), "grounded_conclusion": "네"}))


class QuestionTextTests(unittest.TestCase):
    def test_the_word_bearer_is_not_a_secret(self):
        from agent.router import safe_text
        self.assertEqual(safe_text("Bearer 토큰 있어?"), "Bearer 토큰 있어?")
        self.assertNotIn("eyJhbGciOi", safe_text("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.abc"))
        self.assertIn("[REDACTED]", safe_text("password=hunter2"))


class ExplanationNoteTests(unittest.TestCase):
    def test_a_dropped_explanation_is_said(self):
        result = _unexplained({"status": "ok", "notes": ["a"]}, "rejected")
        self.assertEqual(result["explanation"], "rejected")
        self.assertEqual(result["notes"][0], "a")
        self.assertIn("근거 값과 맞지 않아", result["notes"][1])


if __name__ == "__main__":
    unittest.main()
