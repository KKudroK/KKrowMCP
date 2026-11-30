"""Analyzer command screens end to end: fake rrudrok JSON → service → screen text and memo.

The fake rows follow rrudrok's JSON field names (PodView, DriftFileView,
SummaryView, PodCaseView in KKudroK/rrudrok crates/rrudrok-storage). The
numbers are the 11-29 EC2 run's (27 pods, one target with 3 Pod dumps, 16
drift artifacts, no memfd), where the old path answered "30 pods, all dead".
"""
import json
import tempfile
import unittest
from pathlib import Path

from agent import memo
from agent.presentation import render_result
from mcp_server.config import Config
from mcp_server.service import Service


def pod(name, state, uid, dumps=0, live=0, ns="attack-lab"):
    return {"node_name": "worker-1", "pod_uid": uid, "pod_name": name, "pod_namespace": ns if name else None,
            "pod_ip": None, "state": state, "sandbox_status": None, "pause_pid": None, "netns_inum": None,
            "mntns_inum": None, "live_proc_count": live, "dead_slab_count": 1, "target_dump_count": dumps,
            "death_cause": None, "confidence": "MEDIUM", "basis": {"sources": ["slab"] * 40}}


PODS = ([pod("t1190-helper", "dead", "uid-helper-old"), pod("t1190-victim", "dead", "uid-victim-old")]
        + [pod(f"job-{n}", "dead", f"uid-job-{n}", ns="kube-system") for n in range(20)]
        + [pod(None, "dead", f"uid-unnamed-{n}") for n in range(3)]
        + [pod("t1190-helper", "active", "uid-helper", live=1), pod("t1190-victim", "target", "uid-victim", dumps=3, live=2)])
DRIFT = ([{"drift_id": f"drift:{n}", "node_name": "worker-1", "pod_uid": "uid-victim", "pod_name": "t1190-victim",
           "pod_namespace": "attack-lab", "container_id": None, "host_pid": 1000 + n, "comm": "sh",
           "drift_kind": "identity_mismatch", "backing_source": "vma", "path": f"/tmp/x{n}", "file_id": None,
           "inode_address": None, "unlinked": False, "is_executable": True, "elf_classification": None,
           "size_bytes": 10, "recovered_bytes": 10, "sha256": None, "reconstructed_unit_count": 0,
           "preview_text": "SECRET-PREVIEW", "basis": None} for n in range(10)]
         + [{"drift_id": f"drift:u{n}", "node_name": "worker-1", "pod_uid": None, "pod_name": None, "pod_namespace": None,
             "host_pid": None, "comm": None, "drift_kind": "unlinked_artifact", "backing_source": "dcache",
             "path": f"/var/tmp/y{n}", "unlinked": True, "is_executable": False, "preview_text": None} for n in range(6)])
SUMMARY = {"run_id": "r", "overall_status": "complete", "schema_version": 9, "node_name": "worker-1", "boot_id": "b",
           "kernel_release": "6.8", "is_cluster": False, "started_at": "s", "ended_at": "e",
           "capture_windows": [{"node_name": "worker-1", "started": "02:45:39", "finished": "02:46:01"}],
           "counts": {"nodes": 1, "inputs": 4, "processes": 171, "core_processes": 7, "kernel_only_processes": 164,
                      "pods": 27, "sockets": 344, "horizontal_relations": 5, "cross_layer_chains": 2, "secrets": 71,
                      "session_buffers": 13, "runtime_requests": 0, "drift_files": 16, "carved_artifacts": 0,
                      "code_units": 1546, "runtime_objects": 3867, "goroutines": 40, "diagnostics": 3},
           "engines": [{"engine_name": "kernel", "status": "ok", "error_count": 0, "warning_count": 0}]}
DOSSIER = {"pod": PODS[-1], "capture_window_start": "02:45:39", "capture_window_end": "02:46:01", "clock_domain": "boot",
           "processes": [{"process": {"host_pid": 4000 + n, "comm": "python3", "match_status": "core"},
                          "exe_path": "/usr/bin/python3", "cmdline": ["python3", "-c", "x" * 200], "environ": []} for n in range(30)],
           "relations": [{"relation_id": f"rel:{n}", "relation_kind": "tcp_established", "src_pod_uid": "uid-victim",
                          "src_pod_name": "t1190-victim", "src_pod_namespace": "attack-lab",
                          "dst_pod_uid": "uid-helper", "dst_pod_name": "t1190-helper", "dst_pod_namespace": "attack-lab",
                          "dst_endpoint": "10.0.0.5:8080", "basis": {"why": "y" * 300}} for n in range(40)],
           "sockets": [{"node_name": "worker-1", "sock_address": f"0x{n}", "protocol": "TCP", "state": "ESTABLISHED",
                        "src_ip": "10.0.0.9", "src_port": 40000 + n, "dst_ip": "10.0.0.5", "dst_port": 8080,
                        "owner_pids": [4000]} for n in range(20)],
           "timewait_sockets": [], "chains": [], "secrets": [], "sessions": [], "drift_files": DRIFT[:10],
           "evidence_gaps": [{"code": "NO_WIRE", "severity": "info", "message": "wire not captured"}]}


class RrudrokJSON:
    """Answers like `rrudrok --json show ... --all`; records the arguments."""
    def __init__(self):
        self.calls = []

    def show(self, path, view, **kwargs):
        self.calls.append((view, kwargs))
        if view == "pods":
            rows = PODS
        elif view == "drift":
            rows = [r for r in DRIFT if not kwargs.get("kind") or r["drift_kind"] == kwargs["kind"]]
        elif view == "summary":
            return SUMMARY
        elif view == "pod":
            section = kwargs.get("section")
            if section == "net":
                return {k: DOSSIER[k] for k in ("pod", "relations", "sockets", "timewait_sockets")}
            return DOSSIER
        else:
            rows = []
        if kwargs.get("all"):
            return rows
        return rows[kwargs.get("offset", 0):kwargs.get("offset", 0) + kwargs.get("limit", 50)]


class ScreenTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        (root / "run").mkdir()
        (root / "run" / "analysis.db").write_bytes(b"x")
        config = root / "config.toml"
        config.write_text('[paths]\ndumps="d"\nruns="runs"\nreports="rep"\nstate="st"\n[runs.r1]\npath="run"\n', encoding="utf-8")
        self.cli = RrudrokJSON()
        self.service = Service(Config.load(config), self.cli)

    def tearDown(self):
        self.tmp.cleanup()

    def get(self, view, **selectors):
        args = {"run_id": "r1", "view": view, "limit": 30, "offset": 0}
        args.update(selectors)
        result = self.service.call("get_result", args)
        self.assertEqual(result["status"], "ok", result)
        return result

    def test_pods_are_counted_whole_and_listed_important_first(self):
        result = self.get("pods")
        self.assertTrue(self.cli.calls[-1][1]["all"])
        digest = result["evidence"]["digest"]
        self.assertEqual(digest["total"], 27)
        self.assertEqual(digest["groups"]["state"], {"dead": 25, "active": 1, "target": 1})
        self.assertEqual(digest["same_name"], {"attack-lab/t1190-helper": 2, "attack-lab/t1190-victim": 2})
        text = render_result(result)
        self.assertIn("파드 27개", text)
        self.assertIn("상태: dead 25 · active 1 · target 1", text)
        self.assertIn("Pod 덤프 있는 파드 1 · 살아 있는 프로세스가 있는 파드 2 · 이름 없는 파드 3", text)
        self.assertIn("1. attack-lab/t1190-victim · target · Pod 덤프 3 · 살아 있는 프로세스 2", text)
        self.assertIn("2. attack-lab/t1190-helper · active", text)
        self.assertIn("전체 27건 중 10건 표시", text)
        self.assertNotIn("모두 dead", text)
        items = memo.screen_items(result)
        self.assertEqual(len(items), 10)
        self.assertEqual(items[0]["target"]["pod_uid"], "uid-victim")
        self.assertEqual(items[1]["label"], "attack-lab/t1190-helper")
        self.assertEqual(items[1]["target"]["pod_uid"], "uid-helper")

    def test_list_pods_gives_every_pod_with_its_uid(self):
        pods = self.service.call("list_pods", {"run_id": "r1"})["pods"]
        self.assertEqual(len(pods), 27)
        self.assertEqual(pods[0], {"uid": "uid-victim", "label": "attack-lab/t1190-victim", "state": "target",
                                   "dumps": 3, "live": 2, "node": "worker-1"})

    def test_memfd_question_is_one_screen_with_zero_and_the_drift_total(self):
        empty = render_result(self.get("drift", kind="memfd_fileless"))
        self.assertIn("변조 흔적 0건", empty)
        self.assertIn("조건 없이 보면 변조 흔적 16건입니다", empty)
        self.assertIn("'없었다'는 뜻은 아닙니다", empty)
        drift = render_result(self.get("drift"))
        self.assertIn("변조 흔적 16건", drift)
        # A kind the question did not ask for still shows the whole count.
        some = render_result(self.get("drift", kind="unlinked_artifact"))
        self.assertIn("변조 흔적 6건\n조건 없이 보면 변조 흔적 16건입니다.", some)
        self.assertIn("종류: identity_mismatch 10 · unlinked_artifact 6", drift)
        self.assertNotIn("SECRET-PREVIEW", drift)

    def test_summary_shows_counts_not_metadata(self):
        text = render_result(self.get("summary"))
        self.assertIn("분석 상태: complete", text)
        self.assertIn("노드 1 · 파드 27 · 프로세스 171 · 코어 덤프 프로세스 7 · 커널에서만 본 프로세스 164", text)
        self.assertIn("비밀정보 71 · 세션 버퍼 13 · Go HTTP 요청 0", text)
        self.assertIn("변조 흔적 16", text)
        self.assertNotIn("schema_version", text)

    def test_pod_dossier_is_never_a_byte_count(self):
        # 11-29 EC2: show pod without a section was 15.6 KB → {"bytes_total": 15612}.
        result = self.get("pod", pod="uid-victim")
        envelope = result["evidence"]
        self.assertNotIn("partial_json_preview", json.dumps(envelope["data"]))
        self.assertLessEqual(len(json.dumps(envelope, ensure_ascii=False).encode()), 13000)
        text = render_result(result)
        self.assertIn("파드 attack-lab/t1190-victim · target · Pod 덤프 3", text)
        self.assertIn("[전체 개요] 프로세스 30 · 통신 관계 40 · 소켓 20", text)
        self.assertIn("통신 상대: attack-lab/t1190-helper 40", text)
        net = render_result(self.get("pod", pod="uid-victim", section="net"))
        self.assertIn("[통신] 통신 관계 40 · 소켓 20 · TIME_WAIT 소켓 0", net)
        self.assertIn("1. tcp_established · attack-lab/t1190-victim → attack-lab/t1190-helper", net)
        self.assertIn("전체 60건 중 10건 표시", net)
        net = render_result(self.get("pod", pod="uid-victim", section="net", limit=10))
        self.assertIn("10. tcp_established", net)

    def test_several_screens_number_rows_continuously(self):
        pods = self.get("pods")["evidence"]
        drift = self.get("drift")["evidence"]
        result = {"status": "ok", "evidence": [pods, drift], "views": ["pods", "drift"]}
        text = render_result(result)
        self.assertIn("11. identity_mismatch", text)
        items = memo.screen_items(result)
        self.assertEqual(len(items), memo.MAX_ITEMS)

    def test_digest_keeps_category_names_that_look_like_field_names(self):
        # 11-30 EC2: "프로토콜: wire_payload [REDACTED]" hid the count of a protocol name.
        from mcp_server.shaping import shape
        env = shape("r1", "sessions", [], 12000, summary={"total": 6, "groups": {"protocol": {"wire_payload": 4, "http": 2}},
                                                             "by_pod": {"lab/x password=abc": 6}})
        self.assertEqual(env["digest"]["groups"]["protocol"], {"wire_payload": 4, "http": 2})
        self.assertNotIn("abc", json.dumps(env["digest"]))

    def test_secret_kind_is_shown_and_the_value_is_not(self):
        from mcp_server.shaping import redact
        row = redact({"secret_kind": "env_secret", "key_or_label": "DB_PASSWORD", "raw_value": "hunter2"}, secret_context=True)
        self.assertEqual(row["secret_kind"], "env_secret")
        self.assertEqual(row["raw_value"], "[REDACTED]")

    def test_a_pod_scoped_screen_says_so(self):
        result = self.get("drift", pod="uid-victim")
        result["evidence"]["scope"] = {"pod": "attack-lab/t1190-victim"}
        text = render_result(result)
        self.assertIn("■ 변조 흔적 · 파드 attack-lab/t1190-victim만", text)
        self.assertIn("/pod 만 입력해 파드 선택을 풀어 주세요", text)
        self.assertNotIn("파드 attack-lab/t1190-victim만", render_result(self.get("drift")))

    def test_scenario_ground_truth_comes_from_rrudrok_rows(self):
        from scripts.scenario_check import scenarios, truth
        t = truth(self.service, "r1")
        self.assertEqual((t["pods"], t["drift"], t["memfd"]), (27, 16, 0))
        self.assertEqual(t["first_pod"]["uid"], "uid-victim")
        questions = [s["q"] for s in scenarios(t)]
        self.assertIn("t1190-victim 파드가 누구랑 통신했어?", questions)


if __name__ == "__main__":
    unittest.main()
