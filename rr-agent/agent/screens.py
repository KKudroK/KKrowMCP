"""Analyzer command results as screens: the digest (요약표), then numbered rows.

Written by code from the evidence envelope the service returned. The digest
counts the whole rrudrok result (mcp_server/digest.py); rows are the first
rows of the ordered result. Row numbers here are the memo's #numbers, so
"두 번째 파드" points at line 2 of this screen (memo.py uses display_rows).

No model writes any of this text, so a number here is always rrudrok's.
"""
from __future__ import annotations

import re

from mcp_server.digest import pod_label, technique_label
from mcp_server.shaping import redact
from .router import safe_evidence

ROWS = 10  # numbered rows per screen; memo.MAX_ITEMS is the same

TITLES = {"summary": "전체 요약", "nodes": "노드", "pods": "파드 목록", "diff": "레플리카 비교", "pod": "파드 상세",
          "secrets": "비밀정보", "control-sockets": "제어 소켓", "share-host": "호스트 공유", "between": "통신 관계",
          "chains": "연결 근거", "requests": "Go HTTP 요청", "sessions": "세션", "drift": "변조 흔적", "timeline": "타임라인",
          "attack": "공격 기법(ATT&CK)"}
UNITS = {"pods": "개", "nodes": "개"}
# Section of `show pod` → (Korean name, lists whose rows are shown).
SECTIONS = {"boundary": ("상태·수집 경계", ()), "tree": ("프로세스", ("processes",)), "tty": ("터미널 기록", ("tty_buffers",)),
            "net": ("통신", ("relations", "sockets")), "chains": ("연결 근거", ("chains",)),
            "secrets": ("비밀정보", ("secrets",)), "api": ("SA 토큰·API", ("secrets",)), "sessions": ("세션", ("sessions",)),
            "drift": ("변조 흔적", ("drift_files",)), "control": ("제어 소켓", ("control.connections", "control.calls")),
            "share-host": ("호스트 공유", ("share_host.tasks",)), "host-access": ("호스트 접근", ("host_access.accesses",)),
            "gaps": ("미수집 경계", ("evidence_gaps",))}
LIST_NAMES = {"processes": "프로세스", "relations": "통신 관계", "sockets": "소켓", "timewait_sockets": "TIME_WAIT 소켓",
              "chains": "연결 근거", "secrets": "비밀정보", "sessions": "세션", "drift_files": "변조 흔적",
              "vfs_residuals": "남은 파일", "carved_artifacts": "카빙 조각", "tty_buffers": "터미널 기록",
              "syscall_buffers": "시스템 콜 버퍼", "runtime_objects": "런타임 객체", "control.connections": "제어 연결",
              "control.calls": "제어 호출", "share_host.tasks": "호스트 공유 태스크", "host_access.accesses": "호스트 접근",
              "evidence_gaps": "근거 공백", "slab_decay": "slab 잔존", "goroutines_total": "고루틴",
              "code_units_total": "코드 단위", "connections": "제어 연결", "calls": "제어 호출", "pairs": "비교 쌍",
              "tasks": "태스크", "accesses": "접근 기록"}
GROUP_NAMES = {"state": "상태", "drift_kind": "종류", "secret_kind": "종류", "protocol": "프로토콜",
               "source_kind": "출처", "kind": "종류", "chain_kind": "종류", "confidence": "신뢰도",
               "relation_kind": "종류", "flow_category": "흐름", "status": "판정", "technique": "기법"}
# rrudrok's clock domains, said plainly: a boot-relative time is not a wall-clock time.
CLOCKS = {"KERN_BOOT_NS": "부팅 후 경과 시간 기준, 실제 시각 아님", "CAPTURE_UTC": "UTC", "ANALYSIS_UTC": "분석한 시각(UTC)",
          "UNKNOWN_TIME": "시각 미상", "UNSPECIFIED": "기준 미상"}
SUMMARY_LINES = (  # (Korean label, digest count key) per line of the summary screen
    (("노드", "nodes"), ("파드", "pods"), ("프로세스", "processes"), ("코어 덤프 프로세스", "core_processes"),
     ("커널에서만 본 프로세스", "kernel_only_processes")),
    (("소켓", "sockets"), ("통신 관계", "horizontal_relations"), ("연결 근거", "cross_layer_chains")),
    (("비밀정보", "secrets"), ("세션 버퍼", "session_buffers"), ("Go HTTP 요청", "runtime_requests")),
    (("변조 흔적", "drift_files"), ("카빙 조각", "carved_artifacts"), ("코드 단위", "code_units"),
     ("런타임 객체", "runtime_objects")),
)
# Rows of dict-shaped results that are not a pod dossier.
DICT_ROWS = {"between": ("relations",), "control-sockets": ("connections", "calls"), "diff": ("pairs",),
             "share-host": ("tasks", "accesses", "sharing.tasks", "access.accesses")}
NOTE = "※ 관측값입니다. 실행·성공·인과관계를 따로 입증하지 않습니다."

_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def v(value, limit=60) -> str | None:
    """One observed value as short plain text, masked; None when absent."""
    if value is None or value == "" or isinstance(value, (dict, list)):
        return None
    if type(value) is bool:
        return "예" if value else "아니오"
    text = _CTRL.sub(" ", safe_evidence(redact(str(value))))
    text = " ".join(text.split())
    if not text:
        return None
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _join(*parts, sep=" · ") -> str:
    return sep.join(p for p in parts if p)


def _get(data, dotted):
    for part in dotted.split("."):
        data = data.get(part) if isinstance(data, dict) else None
    return data


def _groups(groups: dict) -> list[str]:
    lines = []
    for key, counts in (groups or {}).items():
        if isinstance(counts, dict) and counts:
            lines.append(f"{GROUP_NAMES.get(key, key)}: " + " · ".join(f"{v(k, 40)} {n}" for k, n in counts.items()))
    return lines


def _top(label, counts: dict | None) -> str | None:
    if not isinstance(counts, dict) or not counts:
        return None
    return f"{label}: " + " · ".join(f"{v(k, 70)} {n}" for k, n in counts.items())


# ---- rows ------------------------------------------------------------------------
def _pid(value):
    return f"pid {value}" if type(value) is int else None


def _endpoint(row, prefix):
    return pod_label(row, prefix) or v(row.get(prefix + "endpoint"), 50) or v(row.get(prefix + "node"), 40)


def line(view: str, row, kind: str | None = None) -> str:
    """One row as one line; kind names the list a pod dossier row came from."""
    if not isinstance(row, dict):
        return v(row, 120) or "(확인 불가)"
    key = kind or view
    if key == "pods":
        return _join(pod_label(row) or f"(이름 없음) {v(row.get('pod_uid'), 13)}", v(row.get("state"), 30),
                     f"Pod 덤프 {row['target_dump_count']}" if type(row.get("target_dump_count")) is int and row["target_dump_count"] > 0 else None,
                     f"살아 있는 프로세스 {row['live_proc_count']}" if type(row.get("live_proc_count")) is int and row["live_proc_count"] > 0 else None,
                     v(row.get("pod_ip"), 40))
    if key in ("drift", "drift_files"):
        return _join(v(row.get("drift_kind"), 30), _join(v(row.get("comm"), 24), _pid(row.get("host_pid")), sep=" "),
                     v(row.get("path"), 70), pod_label(row))
    if key == "secrets":
        origin = pod_label(row, "origin_") or v(row.get("origin_pod_name"), 60)
        return _join(v(row.get("secret_kind"), 30), f"출처 {origin}" if origin else None, v(row.get("origin_source"), 30),
                     f"목격 {row['sighting_count']}회" if type(row.get("sighting_count")) is int else None,
                     "여러 파드에서 보임" if row.get("cross_pod_spread") is True else None)
    if key in ("sessions", "requests"):
        return _join(_join(v(row.get("protocol"), 16), v(row.get("method_or_status"), 16), v(row.get("path_or_uri"), 50), sep=" "),
                     _join(v(row.get("local_endpoint"), 40), v(row.get("remote_endpoint"), 40), sep=" → "),
                     _join(v(row.get("comm"), 24), _pid(row.get("host_pid")), sep=" "), pod_label(row))
    if key == "timeline":
        return _join(v(row.get("timestamp_display"), 32), v(row.get("kind"), 20), v(row.get("summary"), 90))
    if key == "chains":
        src = _join(_endpoint(row, "src_"), v(row.get("src_comm"), 20), sep="/")
        dst = _join(_endpoint(row, "dst_"), v(row.get("dst_comm"), 20), sep="/")
        return _join(v(row.get("chain_kind"), 30), _join(src, dst, sep=" → "), v(row.get("confidence"), 12))
    if key == "relations":
        return _join(v(row.get("relation_kind"), 30), _join(_endpoint(row, "src_"), _endpoint(row, "dst_"), sep=" → "),
                     v(row.get("service_vip"), 40) and f"VIP {v(row.get('service_vip'), 40)}", v(row.get("confidence"), 12))
    if key == "sockets":
        src = _join(v(row.get("src_ip"), 40), v(row.get("src_port"), 6), sep=":")
        dst = _join(v(row.get("dst_ip"), 40), v(row.get("dst_port"), 6), sep=":")
        return _join(v(row.get("protocol"), 10), _join(src, dst, sep=" → ") or v(row.get("unix_path"), 60), v(row.get("state"), 16),
                     "pid " + ",".join(str(p) for p in row["owner_pids"][:3]) if isinstance(row.get("owner_pids"), list) and row["owner_pids"] else None)
    if key == "processes":
        proc = row.get("process") if isinstance(row.get("process"), dict) else row
        return _join(_join(_pid(proc.get("host_pid")), v(proc.get("comm"), 24), sep=" "), v(row.get("exe_path"), 70),
                     f"부모 pid {proc['ppid']}" if type(proc.get("ppid")) is int else None, v(proc.get("match_status"), 20))
    if key == "attack":
        return _join(v(technique_label(row), 70), v(row.get("status"), 24), pod_label(row) or v(row.get("node"), 40),
                     v(row.get("behavior"), 70),
                     f"근거 {len(row['evidence_ids'])}건" if isinstance(row.get("evidence_ids"), list) else None)
    if key == "nodes":
        return _join(v(row.get("node_name"), 50), f"파드 {row.get('pod_count')}" if type(row.get("pod_count")) is int else None,
                     f"프로세스 {row.get('process_count')}" if type(row.get("process_count")) is int else None,
                     f"PodDump {row.get('poddump_count')}" if type(row.get("poddump_count")) is int else None,
                     v(row.get("isolation_status"), 20))
    if key == "evidence_gaps":
        return _join(v(row.get("severity"), 10), v(row.get("code"), 40), v(row.get("message"), 90))
    if key == "pairs":
        base, target = row.get("baseline") or {}, row.get("target") or {}
        return _join(v(row.get("workload_stem"), 40), _join(pod_label(base), pod_label(target), sep=" ↔ "),
                     f"차이 {row['total_differences']}개" if type(row.get("total_differences")) is int else None)
    # Anything else: the first few short scalar fields as key=value.
    parts = []
    for name, value in row.items():
        text = v(value, 40)
        if text and not name.endswith(("_preview", "_hex", "basis")) and name not in ("raw_value",):
            parts.append(f"{name}={text}")
        if len(parts) >= 4:
            break
    return " · ".join(parts) or "(표시할 필드 없음)"


def display_rows(envelope: dict) -> list[tuple[str, dict]]:
    """(list name, row) in screen order: what is numbered on the screen."""
    if not isinstance(envelope, dict):
        return []
    data, view = envelope.get("data"), envelope.get("view")
    if isinstance(data, list):
        return [(view, row) for row in data if isinstance(row, dict)][:ROWS]
    if not isinstance(data, dict) or "partial_json_preview" in data:
        return []
    if view == "pod":
        section = ((envelope.get("digest") or {}).get("section") or (envelope.get("selector") or {}).get("section") or "")
        keys = [k for s in str(section).split(",") if s in SECTIONS for k in SECTIONS[s][1]]
    else:
        keys = list(DICT_ROWS.get(view, ()))
    rows = []
    for key in keys:
        value = _get(data, key)
        if isinstance(value, list):
            rows.extend((key.split(".")[-1], row) for row in value if isinstance(row, dict))
        if len(rows) >= ROWS:
            break
    return rows[:ROWS]


def row_target(view: str, kind: str, row: dict) -> dict:
    """What a numbered row points at, for #n: its pod (by UID when known)."""
    if kind == "relations":
        # The other side of a pod's relation; a pod list row is the pod itself.
        prefix = "dst_"
    elif kind == "chains":
        prefix = "dst_" if row.get("dst_pod_uid") else "src_"
    elif kind == "secrets" or view == "secrets":
        prefix = "origin_"
    else:
        prefix = ""
    label = pod_label(row, prefix)
    uid = row.get(prefix + "pod_uid") if isinstance(row.get(prefix + "pod_uid"), str) else None
    target = {}
    if label:
        target["pod"] = label
    if uid:
        target["pod_uid"] = uid
    return target


# ---- digest lines ------------------------------------------------------------------
COUNT_NAMES = {"pods": "파드", "nodes": "노드", "timeline": "타임라인 이벤트", "control-sockets": "제어 소켓 연결"}


def _count_line(view, table) -> str:
    total = table.get("total")
    unit = UNITS.get(view, "건")
    name = COUNT_NAMES.get(view, TITLES.get(view, "결과"))
    return f"{name} {total}{unit}" if type(total) is int else name


def _engine(item) -> str | None:
    """kernel(partial, 오류 3·경고 1) from one engines_not_ok entry (older digests: a name)."""
    if not isinstance(item, dict):
        return v(item, 40)
    detail = [v(item.get("status"), 20)]
    if type(item.get("error_count")) is int:
        detail.append(f"오류 {item['error_count']}")
    if type(item.get("warning_count")) is int:
        detail.append(f"경고 {item['warning_count']}")
    name = v(item.get("name"), 40)
    detail = ", ".join(d for d in detail if d)
    return f"{name}({detail})" if name and detail else name


SAME_NAMES = 3  # same-name pods listed by name; the rest are counted


def digest_lines(view: str, table: dict) -> list[str]:
    if not isinstance(table, dict) or not table:
        return []
    lines = []
    if view == "summary":
        status = table.get("status")
        lines.append("분석 상태: " + (v(status, 30) or "기록 없음"))
        counts = table.get("counts") or {}
        for group in SUMMARY_LINES:
            parts = [f"{label} {counts[key]}" for label, key in group if type(counts.get(key)) is int]
            if parts:
                lines.append(" · ".join(parts))
        engines = _top("분석 엔진 상태", table.get("engines"))
        if engines:
            lines.append(engines)
        trouble = [_engine(e) for e in table.get("engines_not_ok") or []]
        trouble = [t for t in trouble if t]
        if trouble:
            reason = "완료되지 않은 엔진이 있어 일부 결과만 있습니다" if str(status).lower() == "partial" else "완료가 아닌 엔진"
            lines.append(f"{reason}: " + ", ".join(trouble))
        for window in table.get("capture") or []:
            if isinstance(window, dict):
                clock = CLOCKS.get(str(window.get("clock") or ""), v(window.get("clock"), 30))
                lines.append(f"수집 시간: {v(window.get('node'), 40) or '-'} {v(window.get('started'), 30) or '?'} ~ "
                             f"{v(window.get('finished'), 30) or '?'}" + (f" ({clock})" if clock else ""))
        return lines
    if view == "pod":
        pod = table.get("pod") or {}
        lines.append(_join(f"파드 {v(pod.get('label'), 120) or '(이름 없음)'}", v(pod.get("state"), 30),
                           f"Pod 덤프 {pod['dumps']}" if type(pod.get("dumps")) is int else None,
                           f"노드 {v(pod.get('node'), 40)}" if v(pod.get("node"), 40) else None))
        section = table.get("section")
        lists = table.get("lists") or {}
        names = " · ".join(f"{LIST_NAMES.get(k, k)} {n}" for k, n in lists.items() if type(n) is int)
        if section:
            label = ", ".join(SECTIONS.get(s, (s,))[0] for s in section.split(","))
            lines.append(f"[{label}] " + (names or "항목 없음"))
        else:
            lines.append("[전체 개요] " + (names or "항목 없음"))
        for text in (_top("통신 상대", table.get("peers")), _top("소켓 프로토콜", table.get("socket_protocols")),
                     _top("프로세스 이름", table.get("comms")), _top("변조 종류", table.get("drift_kinds"))):
            if text:
                lines.append(text)
        boundary = table.get("boundary") or {}
        if boundary.get("capture_window_start") or boundary.get("capture_window_end"):
            lines.append(f"수집 시간창: {v(boundary.get('capture_window_start'), 30) or '?'} ~ {v(boundary.get('capture_window_end'), 30) or '?'}")
        if not section:
            lines.append("자세히 보려면 통신·프로세스·변조 흔적·세션·비밀정보 중 하나를 골라 물어봐 주세요.")
        return lines
    if view == "nodes":
        parts = [f"노드 {table['total']}개"] if type(table.get("total")) is int else []
        parts += [f"{label} 합계 {table[key]}" for key, label in (("pods", "파드"), ("processes", "프로세스"), ("poddumps", "PodDump"))
                  if type(table.get(key)) is int]
        return [" · ".join(parts)] if parts else []
    if view == "diff":
        parts = [f"비교 쌍 {table['total']}개"] if type(table.get("total")) is int else []
        if type(table.get("differences")) is int:
            parts.append(f"차이 합계 {table['differences']}")
        if type(table.get("unmatched_groups")) is int:
            parts.append(f"짝 없는 그룹 {table['unmatched_groups']}")
        return [" · ".join(parts)] if parts else []
    if "total" in table:
        lines.append(_count_line(view, table))
        whole = table.get("unfiltered_total")
        if type(whole) is int and type(table.get("total")) is int and whole != table["total"] and table["total"] > 0:
            lines.append(f"조건 없이 보면 {COUNT_NAMES.get(view, TITLES.get(view, '결과'))} {whole}{UNITS.get(view, '건')}입니다.")
    lines.extend(_groups(table.get("groups")))
    extra = []
    if view == "pods":
        for key, label in (("with_dumps", "Pod 덤프 있는 파드"), ("live", "살아 있는 프로세스가 있는 파드"), ("unnamed", "이름 없는 파드")):
            if type(table.get(key)) is int:
                extra.append(f"{label} {table[key]}")
    if view == "drift":
        for key, label in (("executable", "실행 파일"), ("unlinked", "삭제된 채 남은 파일")):
            if type(table.get(key)) is int:
                extra.append(f"{label} {table[key]}")
    if view == "secrets" and type(table.get("cross_pod")) is int:
        extra.append(f"여러 파드에서 보인 것 {table['cross_pod']}")
    if view == "between":
        for key, label in (("no_cross_link_nodes", "연결 없는 노드"), ("no_cross_link_pods", "연결 없는 파드"), ("hidden_infra", "숨긴 인프라 연결")):
            if type(table.get(key)) is int:
                extra.append(f"{label} {table[key]}")
    if extra and table.get("total") != 0:
        lines.append(" · ".join(extra))
    by_pod = _top("파드별", table.get("by_pod"))
    if by_pod:
        lines.append(by_pod)
    namespaces = _top("네임스페이스", table.get("namespaces"))
    if namespaces:
        lines.append(namespaces)
    same = table.get("same_name")
    if isinstance(same, dict) and same:
        # 16 pairs made one line of ~1,000 characters (12-01 RS04).
        shown = list(same.items())[:SAME_NAMES]
        rest = len(same) - len(shown)
        lines.append("같은 이름 파드: " + ", ".join(f"{v(k, 80)} {n}개" for k, n in shown)
                     + (f" 외 {rest}가지" if rest > 0 else "") + " (UID로 구분합니다)")
    if isinstance(table.get("lists"), dict) and table["lists"]:
        lines.append(" · ".join(f"{LIST_NAMES.get(k, k)} {n}" for k, n in table["lists"].items()))
    return lines


def _depths(rows) -> dict:
    """Depth of each shown process under its shown parent (lineage indentation)."""
    procs = {}
    for kind, row in rows:
        if kind == "processes" and isinstance(row, dict):
            proc = row.get("process") if isinstance(row.get("process"), dict) else row
            if type(proc.get("host_pid")) is int:
                procs[proc["host_pid"]] = (proc.get("ppid"), row)
    depth = {}
    for pid, (ppid, row) in procs.items():
        n, seen = 0, {pid}
        while ppid in procs and ppid not in seen and n < 8:
            seen.add(ppid)
            n += 1
            ppid = procs[ppid][0]
        depth[id(row)] = n
    return depth


# ---- the screen --------------------------------------------------------------------
def render_screen(envelope: dict, start: int = 1) -> tuple[str, int]:
    """(text, number of numbered rows). Rows are numbered from start."""
    view = envelope.get("view")
    table = envelope.get("digest") if isinstance(envelope.get("digest"), dict) else {}
    selector = envelope.get("selector") if isinstance(envelope.get("selector"), dict) else {}
    condition = ", ".join(f"{key}={v(selector[key], 40)}" for key in ("kind", "query", "section") if selector.get(key))
    title = TITLES.get(view, "결과") + (f" ({condition})" if condition else "")
    # A pod picked earlier narrows every later screen; say so on the screen
    # (11-30 EC2: "변조 흔적 2건" was one pod's, the run had 16).
    scope = envelope.get("scope") if isinstance(envelope.get("scope"), dict) else {}
    pod_scope = None if view == "pod" else (scope.get("pod") or selector.get("pod"))
    if pod_scope:
        title += f" · 파드 {v(pod_scope, 120)}만"
    lines = [f"■ {title} [{envelope.get('id')}]"]
    lines.extend(digest_lines(view, table))
    rows = display_rows(envelope)
    depth = _depths(rows)
    for number, (kind, row) in enumerate(rows, start):
        indent = ("  " * (depth.get(id(row), 0) - 1) + "└ ") if depth.get(id(row), 0) > 0 else ""
        lines.append(f"{number}. {indent}{line(view, row, kind)}")
    total = table.get("total")
    if view == "pod":
        totals = table.get("lists") or {}
        total = sum(totals.get(k, 0) for k in [k for s in str(table.get("section") or "").split(",") if s in SECTIONS
                                               for k in SECTIONS[s][1]] if type(totals.get(k)) is int) or None
    if type(total) is int and total == 0:
        if type(table.get("unfiltered_total")) is int:
            lines.append(f"조건 없이 보면 {COUNT_NAMES.get(view, TITLES.get(view, '결과'))} {table['unfiltered_total']}{UNITS.get(view, '건')}입니다.")
        lines.append("이 조건으로 조회된 항목이 0건입니다. 수집 범위 밖이었을 수 있으니 '없었다'는 뜻은 아닙니다.")
    elif rows and type(total) is int and total > len(rows):
        order = " (중요한 순: Pod 덤프 → 살아 있는 프로세스 → 이름 있는 파드)" if view == "pods" else ""
        lines.append(f"전체 {total}건 중 {len(rows)}건 표시{order}. 나머지는 조건(종류·파드·검색어)을 붙여 물어봐 주세요.")
    if pod_scope:
        lines.append("선택된 파드만 본 결과입니다. run 전체를 보려면 /pod 만 입력해 파드 선택을 풀어 주세요.")
    elif scope.get("whole_run"):
        lines.append(f"질문이 전체를 물어서 선택된 파드({v(scope['whole_run'], 120)})로 좁히지 않고 run 전체를 봤습니다. "
                     "파드 선택은 그대로입니다.")
    if table.get("partial") is True:
        lines.append("※ 결과가 너무 커서 한 페이지만 읽었습니다. 위 개수는 이 페이지 기준입니다.")
    elif envelope.get("truncated") is True and not rows and not table:
        lines.append("※ 결과가 커서 일부 필드만 담았습니다. 원본 전체는 --json으로 볼 수 있습니다.")
    return "\n".join(lines), len(rows)


def render_screens(envelopes: list, failed=None) -> str:
    parts, number = [], 1
    for env in envelopes:
        if isinstance(env, dict):
            text, count = render_screen(env, number)
            parts.append(text)
            number += count
    for item in failed or []:
        if isinstance(item, dict):
            parts.append(f"※ {TITLES.get(item.get('view'), '일부')} 화면은 조회하지 못했습니다. 조회 실패라서 결과가 없다고 판단할 수 없습니다.")
    parts.append(NOTE)
    return "\n\n".join(parts)
