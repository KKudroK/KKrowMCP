"""What went wrong on the RS04 dump (pyloose → perfctl, 12-01) and stays fixed.

Each test names the question or screen that misled the analyst on EC2."""
import json
import tempfile
import unittest
from pathlib import Path

from agent.cells.query import ground
from agent.presentation import last_stage, render_result
from agent.screens import digest_lines, render_screen
from agent import style
from mcp_server.config import Config
from mcp_server.digest import summarize, tree_order
from mcp_server.service import Service


def plan(*screens, need="show"):
    return {"need": need, "mode": "fixed", "screens": list(screens)}


class GroundingTests(unittest.TestCase):
    def test_kind_from_the_last_screen_is_dropped(self):
        grounded = ground(plan({"view": "drift", "kind": "memfd_fileless"}), "변조 흔적 전체 보여 줘")
        self.assertEqual(grounded["screens"], [{"view": "drift"}])
        self.assertIn("kind=memfd_fileless", grounded["adjusted"][0])

    def test_kind_the_question_names_is_kept(self):
        grounded = ground(plan({"view": "drift", "kind": "memfd_fileless"}), "memfd 흔적 있어?")
        self.assertEqual(grounded["screens"], [{"view": "drift", "kind": "memfd_fileless"}])
        self.assertNotIn("adjusted", grounded)

    def test_timeline_without_a_kind(self):
        self.assertEqual(ground(plan({"view": "timeline", "kind": "sandbox"}), "타임라인 보여 줘")["screens"],
                         [{"view": "timeline"}])

    def test_screen_title_wins_over_a_similar_screen(self):
        grounded = ground(plan({"view": "between"}), "연결 근거 보여 줘")
        self.assertEqual(grounded["screens"], [{"view": "chains"}])

    def test_masquerade_words_pick_identity_mismatch(self):
        grounded = ground(plan({"view": "drift", "kind": "unlinked_artifact", "query": "httpd"}),
                          "httpd로 이름을 바꾼 프로세스 보여 줘")
        self.assertEqual(grounded["screens"], [{"view": "drift", "query": "httpd", "kind": "identity_mismatch"}])

    def test_named_kind_replaces_a_screen_that_cannot_show_it(self):
        # 12-01 EC2 (v10 run): the model chose the pod list for this question.
        grounded = ground(plan({"view": "pods"}), "httpd로 이름을 바꾼 프로세스 보여 줘")
        self.assertEqual(grounded["screens"], [{"view": "drift", "kind": "identity_mismatch"}])
        self.assertIn("pods → drift", grounded["adjusted"][0])

    def test_search_word_not_in_the_question_is_dropped(self):
        grounded = ground(plan({"view": "drift", "query": "xmrig"}), "변조 흔적 보여 줘")
        self.assertEqual(grounded["screens"], [{"view": "drift"}])

    def test_pod_section_counts_as_the_named_screen(self):
        grounded = ground(plan({"view": "pod", "section": "sessions"}), "jupyter 파드 세션 보여 줘")
        self.assertEqual(grounded["screens"], [{"view": "pod", "section": "sessions"}])

    def test_host_share_screen_keeps_both_kinds(self):
        self.assertEqual(ground(plan({"view": "share-host"}), "호스트 공유 보여 줘")["screens"], [{"view": "share-host"}])


def proc(pid, ppid, comm):
    return {"process": {"host_pid": pid, "ppid": ppid, "comm": comm, "match_status": "core"}, "exe_path": f"/bin/{comm}"}


class ScreenTests(unittest.TestCase):
    def test_lineage_is_parent_first_and_indented(self):
        rows = [proc(30, 20, "sh"), proc(10, 1, "tini"), proc(20, 10, "python3"), proc(40, 10, "httpd")]
        self.assertEqual([r["process"]["host_pid"] for r in tree_order(rows)], [10, 20, 30, 40])
        envelope = {"id": "E-0123456789abcdef", "view": "pod", "selector": {"section": "tree"},
                    "digest": {"pod": {"label": "ns/p"}, "section": "tree", "lists": {"processes": 4}},
                    "data": {"processes": tree_order(rows)}}
        text, count = render_screen(envelope)
        self.assertEqual(count, 4)
        self.assertIn("1. pid 10 tini · /bin/tini · 부모 pid 1", text)
        self.assertIn("2. └ pid 20 python3", text)
        self.assertIn("3.   └ pid 30 sh", text)
        self.assertIn("4. └ pid 40 httpd", text)

    def test_partial_says_why_and_boot_clock_is_not_a_time_of_day(self):
        table = summarize("summary", {"overall_status": "partial", "counts": {"pods": 43},
                                      "engines": [{"engine_name": "kernel", "status": "partial", "error_count": 2, "warning_count": 0},
                                                  {"engine_name": "runtime", "status": "ok"}],
                                      "capture_windows": [{"node_name": "k8s-worker1", "started": "+101.2s", "finished": "+103.0s",
                                                           "clock_domain": "KERN_BOOT_NS"}]})
        text = "\n".join(digest_lines("summary", table))
        self.assertIn("완료되지 않은 엔진이 있어 일부 결과만 있습니다: kernel(partial, 오류 2)", text)
        self.assertIn("부팅 후 경과 시간 기준, 실제 시각 아님", text)

    def test_same_name_pods_fit_on_one_short_line(self):
        rows = [{"pod_name": f"job-{n}", "pod_namespace": "lab", "pod_uid": f"u{n}{k}", "state": "dead"}
                for n in range(16) for k in range(2)]
        line = [l for l in digest_lines("pods", summarize("pods", rows)) if l.startswith("같은 이름 파드")][0]
        self.assertIn("외 13가지", line)
        self.assertLess(len(line), 200)

    def test_namespaces_show_leftover_pods(self):
        rows = [{"pod_name": "jupyter-notebook", "pod_namespace": "rs04-fileless", "pod_uid": "a"},
                {"pod_name": "x", "pod_namespace": "aes-demo", "pod_uid": "b"},
                {"pod_name": "y", "pod_namespace": "aes-demo", "pod_uid": "c"}]
        self.assertIn("네임스페이스: aes-demo 2 · rs04-fileless 1", digest_lines("pods", summarize("pods", rows)))

    def test_attack_rows(self):
        rows = [{"technique": {"id": "T1036.005", "name": "Match Legitimate Name or Location"}, "status": "observed",
                 "behavior": "httpd runs a deleted /tmp/.perfcc", "node": "k8s-worker1", "pod_name": "jupyter-notebook",
                 "pod_uid": "u", "evidence_ids": ["drift:1", "drift:2"]}]
        table = summarize("attack", rows)
        envelope = {"id": "E-0123456789abcdef", "view": "attack", "selector": {}, "digest": table, "data": rows}
        text, _ = render_screen(envelope)
        self.assertIn("공격 기법(ATT&CK) 1건", text)
        self.assertIn("1. T1036.005 Match Legitimate Name or Location · observed · jupyter-notebook", text)
        self.assertIn("근거 2건", text)

    def test_paths_inside_the_dump_are_shown(self):
        envelope = {"id": "E-0123456789abcdef", "view": "drift", "selector": {}, "digest": {"total": 1},
                    "data": [{"drift_kind": "identity_mismatch", "comm": "httpd", "host_pid": 2747, "path": "/tmp/.perfcc"}]}
        text, _ = render_screen(envelope)
        self.assertIn("/tmp/.perfcc", text)
        self.assertNotIn("[PATH]", text)


class MessageTests(unittest.TestCase):
    def test_old_rrudrok_and_case_json_errors_say_what_to_do(self):
        from agent.answer import _RULES
        import re

        def say(raw):
            for pattern, build in _RULES:
                if re.search(pattern, raw, re.I):
                    return build({"raw": raw})
        self.assertIn("show attack", say("rrudrok exited 2: error: unrecognized subcommand 'attack'"))
        text = say("rrudrok exited 2: unknown field `node`, expected one of `kernel_dump`, `isf`, `pod_manifests`")
        self.assertIn("모르는 항목 node", text)
        self.assertIn("kernel_dump, isf, pod_manifests", text)

    def test_status_shows_the_analyzer_stage(self):
        self.assertEqual(last_stage("start\n\x1b[2Kkernel: scanning tasks 40%\r\n\n"), "kernel: scanning tasks 40%")
        text = render_result({"status": "running", "run_id": "rs04-x", "log_tail": "runtime: Go objects 12/40\n"})
        self.assertIn("지금 단계(분석기 로그 마지막 줄): runtime: Go objects 12/40", text)


class StyleTests(unittest.TestCase):
    """One color rule for every answer (agent/style.py docstring)."""

    def test_a_blank_line_and_the_label_start_the_answer_with_no_line_across(self):
        # 12-01: the user dropped the line; the blank line and the label are enough.
        text = style.render("■ 변조 흔적 [E-0123456789abcdef]\n1. memfd_fileless · HIGH", color=False, width=60)
        self.assertEqual(text.splitlines(), ["", "[답변]", "■ 변조 흔적 [E-0123456789abcdef]", "", "1. memfd_fileless · HIGH"])
        self.assertNotIn("─", text)
        self.assertNotIn("│", text)
        self.assertNotIn("\x1b[", text)

    def test_the_label_carries_the_color_of_the_kind(self):
        lines = {tone: style.render("x", tone=tone, color=True).splitlines()
                 for tone in ("ok", "clarification", "approval_required", "error", "notice")}
        self.assertTrue(all(v[0] == "" for v in lines.values()))
        self.assertIn("\x1b[1;" + style.ACCENT + "m[답변]", lines["ok"][1])
        self.assertIn("\x1b[1;" + style.AMBER + "m[확인 필요]", lines["clarification"][1])
        self.assertIn("\x1b[1;" + style.AMBER + "m[승인 필요]", lines["approval_required"][1])
        self.assertIn("\x1b[1;" + style.RED + "m[처리 못 함]", lines["error"][1])
        self.assertEqual(style.tone_of({"status": "approval_required"}), "approval_required")
        self.assertEqual(style.tone_of({"status": "unverified"}), "ok")

    def test_every_role_the_cli_uses_has_a_color(self):
        # 12-01: prompt and progress were dropped from the palette; a color
        # terminal would have failed on the first prompt.
        for role in ("prompt", "progress", "title", "dim", "accent", "label", "label_warn", "error"):
            self.assertTrue(style.paint("x", role, True).startswith("\x1b["))

    def test_every_category_of_the_screen_gets_the_same_color(self):
        result = {"status": "ok", "evidence": {"digest": {"groups": {"drift_kind": {
            "unlinked_artifact": 61, "writable_container_artifact": 20, "memfd_fileless": 1, "기타": 3}}}}}
        cats = style.categories(result)
        self.assertEqual(cats, {"unlinked_artifact", "writable_container_artifact", "memfd_fileless"})
        line = style.style_line("종류: unlinked_artifact 61 · writable_container_artifact 20 · memfd_fileless 1", True, cats)
        for value in cats:
            self.assertIn("\x1b[" + style.ACCENT + "m" + value + "\x1b[0m", line)
        long = "T1036.005 Match Legitimate Resource Name or Location"
        self.assertIn("\x1b[" + style.ACCENT + "m" + long[:39] + "…\x1b[0m", style.style_line("기법: " + long[:39] + "… 1", True, {long}))
        # A process name that contains a category word is not colored as one.
        self.assertNotIn("\x1b[" + style.ACCENT, style.style_line("2. httpd · /memfd:pyloose_x", True, {"pyloose_x"}))

    def test_only_grades_written_by_rrudrok_are_red_amber_green(self):
        line = style.style_line("3. conntrack_snat_egress · a → b · HIGH", True, {"conntrack_snat_egress"})
        self.assertIn("\x1b[1;" + style.RED + "mHIGH", line)
        self.assertIn("\x1b[" + style.AMBER + "mMEDIUM", style.style_line("1. x · MEDIUM", True))
        self.assertIn("\x1b[" + style.GREEN + "mcomplete", style.style_line("분석 상태: complete", True))
        self.assertNotIn("\x1b[", style.style_line("4. x · LOW", True).split("4.")[1].replace("\x1b[0m", ""))

    def test_roles_title_number_note_limit_reference(self):
        self.assertTrue(style.style_line("■ 제목", True).startswith("\x1b[1m■ 제목"))
        self.assertTrue(style.style_line("12. 행", True).startswith("\x1b[1m12.\x1b[0m"))
        self.assertEqual(style.style_line("※ 관측값입니다.", True), "\x1b[" + style.GRAY + "m※ 관측값입니다.\x1b[0m")
        self.assertTrue(style.style_line("이 조건으로 조회된 항목이 0건입니다.", True).startswith("\x1b[" + style.AMBER + "m"))
        self.assertIn("\x1b[" + style.GRAY + "m[E-0123456789abcdef]", style.style_line("■ 변조 흔적 [E-0123456789abcdef]", True))

    def test_korean_wraps_by_terminal_columns(self):
        parts = style.wrap("1. " + "가" * 50, 40)
        self.assertTrue(all(style.cells(p) <= 40 for p in parts))
        self.assertTrue(parts[1].startswith("   "))

    def test_no_color_env(self):
        import os
        from unittest.mock import patch
        with patch.dict(os.environ, {"NO_COLOR": "1"}):
            self.assertFalse(style.use_color("auto"))
        self.assertTrue(style.use_color("always"))


class CLITests(unittest.TestCase):
    def test_cli_prints_with_color_on(self):
        import io
        from contextlib import redirect_stdout
        import cli
        cli.LOOK.update(color=True, spaced=True)
        try:
            out = io.StringIO()
            with redirect_stdout(out):
                cli._display({"status": "clarification", "message": "어떤 파드를 볼까요?"})
                cli.Progress()._print("  ·    1초  질문 해석 중")
            self.assertIn("[확인 필요]", out.getvalue())
        finally:
            cli.LOOK.update(color=False)

    def test_one_failing_question_does_not_end_the_session(self):
        import cli

        class Broken:
            def handle(self, question):
                raise RuntimeError("Unable to store generated code audit")
        result = cli._ask(Broken(), "엮어서 봐 줘")
        self.assertEqual(result["status"], "error")
        self.assertIn("다른 질문은 계속할 수 있습니다", result["message"])


class FindRowsTests(unittest.TestCase):
    """CodeAct searches every row on the server instead of judging from a first page."""

    def service(self, cli):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "run").mkdir()
        (root / "run" / "analysis.db").write_bytes(b"x")
        config = root / "config.toml"
        config.write_text('[paths]\ndumps="d"\nruns="runs"\nreports="rep"\nstate="st"\n[runs.r1]\npath="run"\n', encoding="utf-8")
        return Service(Config.load(config), cli)

    def test_matches_beyond_the_first_page(self):
        rows = [{"drift_kind": "writable_container_artifact", "comm": "python3", "host_pid": n, "path": f"/x/{n}"} for n in range(100)]
        rows += [{"drift_kind": "identity_mismatch", "comm": "httpd", "host_pid": 2747, "path": "/tmp/.perfcc"},
                 {"drift_kind": "unlinked_artifact", "comm": "httpd", "host_pid": 2747, "path": "/tmp/.perfcc"}]

        class CLI:
            def show(self, path, view, **kwargs):
                return rows
        result = self.service(CLI()).call("find_rows", {"run_id": "r1", "view": "drift", "where": {"comm": "HTTPD"},
                                                        "fields": ["drift_kind", "path"]})
        self.assertEqual((result["matched"], result["scanned"]), (2, 102))
        self.assertEqual(result["evidence"]["data"], [{"drift_kind": "identity_mismatch", "path": "/tmp/.perfcc"},
                                                      {"drift_kind": "unlinked_artifact", "path": "/tmp/.perfcc"}])

    def test_follows_a_pid_inside_pod_process_rows(self):
        dossier = {"pod": {"pod_uid": "u"}, "processes": [proc(10, 1, "tini"), proc(2747, 10, "httpd")], "tty_buffers": []}

        class CLI:
            def show(self, path, view, **kwargs):
                return dossier
        result = self.service(CLI()).call("find_rows", {"run_id": "r1", "view": "pod", "pod": "u", "section": "tree",
                                                        "where": {"process.host_pid": 2747}})
        self.assertEqual(result["matched"], 1)
        self.assertEqual(result["evidence"]["data"][0]["_list"], "processes")
        self.assertEqual(result["evidence"]["data"][0]["exe_path"], "/bin/httpd")

    def test_bad_where_is_refused(self):
        class CLI:
            def show(self, path, view, **kwargs):
                return []
        result = self.service(CLI()).call("find_rows", {"run_id": "r1", "view": "drift", "where": ["comm"]})
        self.assertEqual(result["status"], "error")


class IOCScanTests(unittest.TestCase):
    def test_whole_run_is_scanned_and_private_addresses_are_counted(self):
        class CLI:
            def __init__(self):
                self.views = []

            def show(self, path, view, **kwargs):
                self.views.append(view)
                if view == "between":
                    return {"relations": [{"dst_endpoint": "192.168.76.10:18082"}, {"dst_endpoint": "8.8.4.4:443"}]}
                if view == "requests":
                    from mcp_server.rrudrok_cli import CLIError
                    raise CLIError("rrudrok exited 2")
                return []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "run").mkdir()
            (root / "run" / "analysis.db").write_bytes(b"x")
            config = root / "config.toml"
            config.write_text('[paths]\ndumps="d"\nruns="runs"\nreports="rep"\nstate="st"\n[runs.r1]\npath="run"\n', encoding="utf-8")
            cli = CLI()
            result = Service(Config.load(config), cli).call("extract_iocs", {"run_id": "r1"})
        self.assertEqual(set(cli.views), set(Service.IOC_VIEWS))
        self.assertEqual([i["value"] for i in result["items"]], ["8.8.4.4"])
        self.assertEqual(result["private_ips"], {"192.168.76.10": 1})
        self.assertEqual(result["failed"], ["requests"])
        text = render_result(result)
        self.assertIn("관측된 공개 지표: 1개", text)
        self.assertIn("읽지 못한 결과: Go HTTP 요청", text)
        self.assertIn("192.168.76.10", text)


if __name__ == "__main__":
    unittest.main()
