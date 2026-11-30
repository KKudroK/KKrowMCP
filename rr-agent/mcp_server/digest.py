"""요약표 (digest): counts computed by code from the whole rrudrok result.

rrudrok returns rows; it does not return totals or breakdowns in JSON. Before
this module, rr-agent asked rrudrok for one page (limit=30), cut that page to
12 KB and let the model generalize from what was left ("30 pods, all dead"
for a run with 27 pods, one of them a target). Now the service asks rrudrok
for every row (--all), counts here, orders the rows, and only then cuts the
page that is shown. The digest is small and is never cut.

Only counts, category values (state, kind, protocol) and pod identities are
taken. No payloads, previews or secret values.
"""
from __future__ import annotations

from collections import Counter

# Category fields counted for each list view, in display order.
GROUPS = {
    "pods": ("state",),
    "drift": ("drift_kind",),
    "secrets": ("secret_kind",),
    "sessions": ("protocol", "source_kind"),
    "requests": ("protocol",),
    "timeline": ("kind",),
    "chains": ("chain_kind", "confidence"),
}
# Views whose rows belong to a pod: count rows per pod as well.
BY_POD = ("drift", "secrets", "sessions", "requests", "chains")
# Lists inside one pod (show pod), by rrudrok section.
POD_LISTS = {
    "boundary": (),
    "tree": ("processes", "tty_buffers", "syscall_buffers", "runtime_objects"),
    "tty": ("tty_buffers",),
    "net": ("relations", "sockets", "timewait_sockets"),
    "chains": ("chains",),
    "secrets": ("secrets",),
    "api": ("secrets",),
    "sessions": ("sessions",),
    "drift": ("drift_files", "vfs_residuals", "carved_artifacts"),
    "control": ("control.connections", "control.calls"),
    "share-host": ("share_host.tasks", "host_access.accesses"),
    "host-access": ("host_access.accesses",),
    "gaps": ("evidence_gaps", "slab_decay"),
}
# The lists a screen numbers for each section: kept when the dossier is cut.
SHOWN = {"tree": ("processes",), "tty": ("tty_buffers",), "net": ("relations", "sockets"), "chains": ("chains",),
         "secrets": ("secrets",), "api": ("secrets",), "sessions": ("sessions",), "drift": ("drift_files",),
         "control": ("control",), "share-host": ("share_host",), "host-access": ("host_access",),
         "gaps": ("evidence_gaps",)}


def shown_lists(view: str, selector: dict | None) -> tuple:
    if view != "pod":
        return ()
    section = (selector or {}).get("section") or ""
    return ("pod", *[k for s in str(section).split(",") for k in SHOWN.get(s, ())])


ALL_POD_LISTS = ("processes", "relations", "sockets", "timewait_sockets", "chains", "secrets", "sessions",
                 "drift_files", "vfs_residuals", "carved_artifacts", "tty_buffers", "control.connections",
                 "control.calls", "share_host.tasks", "host_access.accesses", "evidence_gaps")
SUMMARY_COUNTS = ("nodes", "pods", "processes", "core_processes", "kernel_only_processes", "sockets",
                  "horizontal_relations", "cross_layer_chains", "secrets", "session_buffers", "runtime_requests",
                  "drift_files", "carved_artifacts", "code_units", "runtime_objects", "goroutines", "diagnostics")
TOP = 8  # categories or pods listed per breakdown; the rest are summed as "기타"


def _text(value, limit=80):
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return None
    text = " ".join(str(value).split())
    return text[:limit] if text else None


def pod_label(row: dict, prefix: str = "") -> str | None:
    """namespace/name of the pod a row belongs to; None when unnamed."""
    if not isinstance(row, dict):
        return None
    ns = _text(row.get(prefix + "pod_namespace"), 63)
    name = _text(row.get(prefix + "pod_name"), 120)
    if name and "/" not in name and ns:
        return f"{ns}/{name}"
    return name


def _count(values) -> dict:
    """Counter as an ordered dict: most common first, then '기타'."""
    counter = Counter(v for v in values if v is not None)
    common = counter.most_common(TOP)
    out = {key: n for key, n in common}
    rest = sum(counter.values()) - sum(out.values())
    if rest:
        out["기타"] = rest
    return out


def _get(data: dict, dotted: str):
    value = data
    for part in dotted.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def _rows_by_pod(rows, view):
    prefix = "src_" if view == "chains" else ""
    labels = []
    for row in rows:
        if view == "secrets":
            label = pod_label(row, "origin_") or _text(row.get("origin_pod_name"), 120)
        else:
            label = pod_label(row, prefix)
        labels.append(label or "(파드 미상)")
    return _count(labels)


# ---- row order ----------------------------------------------------------
def pod_rank(row: dict) -> tuple:
    """Same preference as rrudrok's own pod selector: pods with dumps, then
    pods with live processes, then named pods, then the rest."""
    dumps = row.get("target_dump_count") if type(row.get("target_dump_count")) is int else 0
    live = row.get("live_proc_count") if type(row.get("live_proc_count")) is int else 0
    state = str(row.get("state") or "").lower()
    return (dumps <= 0, live <= 0, "dead" in state or "residual" in state, not row.get("pod_name"))


def _pid_of(row):
    proc = row.get("process") if isinstance(row, dict) and isinstance(row.get("process"), dict) else row
    return (proc.get("host_pid"), proc.get("ppid")) if isinstance(proc, dict) else (None, None)


def tree_order(rows: list) -> list:
    """Processes parent first, children under it (by PID): a lineage, not a flat list.

    Rows whose parent is not in the list start a new branch (12-01 RS04: "계보"
    showed processes without their parents)."""
    pids = {_pid_of(r)[0] for r in rows}
    children = {}
    roots = []
    for row in rows:
        pid, ppid = _pid_of(row)
        (children.setdefault(ppid, []) if ppid in pids and ppid != pid else roots).append(row)
    key = lambda r: (_pid_of(r)[0] if type(_pid_of(r)[0]) is int else 1 << 62)  # noqa: E731
    out, seen = [], set()

    def walk(row):
        if id(row) in seen:
            return
        seen.add(id(row))
        out.append(row)
        for child in sorted(children.get(_pid_of(row)[0], []), key=key):
            walk(child)
    for row in sorted(roots, key=key):
        walk(row)
    out.extend(r for r in rows if id(r) not in seen)  # a PID cycle: keep every row
    return out


def order(view: str, rows: list) -> list:
    """Important rows first, so the first page shows them. Stable otherwise."""
    if view == "processes":
        return tree_order(rows)
    if view == "pods":
        return sorted(rows, key=lambda row: pod_rank(row) if isinstance(row, dict) else (True,) * 4)
    return rows


# ---- digest -------------------------------------------------------------
def summarize(view: str, data, selector: dict | None = None) -> dict:
    """The counts for one view. Never raises on an unexpected shape."""
    try:
        if view == "summary" and isinstance(data, dict):
            return _summary(data)
        if view == "pod" and isinstance(data, dict):
            return _pod(data, (selector or {}).get("section"))
        if view == "between" and isinstance(data, dict):
            return _between(data)
        if view == "nodes" and isinstance(data, list):
            return _nodes(data)
        if view == "diff" and isinstance(data, dict):
            return _diff(data)
        if view == "attack" and isinstance(data, list):
            return _attack(data)
        if isinstance(data, list):
            return _list(view, data)
        if isinstance(data, dict):
            return {"lists": _lists(data)}
    except (TypeError, ValueError, AttributeError):
        pass
    return {}


def _list(view, rows):
    out = {"total": len(rows)}
    groups = {}
    for key in GROUPS.get(view, ()):
        values = [_text(row.get(key), 60) if isinstance(row, dict) else None for row in rows]
        if any(v is not None for v in values):
            groups[key] = _count(values)
    if groups:
        out["groups"] = groups
    if view == "pods":
        out["with_dumps"] = sum(1 for r in rows if isinstance(r, dict) and type(r.get("target_dump_count")) is int and r["target_dump_count"] > 0)
        out["live"] = sum(1 for r in rows if isinstance(r, dict) and type(r.get("live_proc_count")) is int and r["live_proc_count"] > 0)
        out["unnamed"] = sum(1 for r in rows if isinstance(r, dict) and not r.get("pod_name"))
        # Pods from earlier experiments on the same nodes stay in kernel memory
        # (12-01 RS04: 32 dead pods from other namespaces); the namespace
        # breakdown shows that at a glance.
        namespaces = _count(_text(r.get("pod_namespace"), 63) or "(네임스페이스 미상)" for r in rows if isinstance(r, dict))
        if len(namespaces) > 1:
            out["namespaces"] = namespaces
        names = Counter(pod_label(r) for r in rows if isinstance(r, dict) and r.get("pod_name"))
        repeated = {name: n for name, n in names.items() if name and n > 1}
        if repeated:
            out["same_name"] = repeated
    if view in BY_POD and rows:
        out["by_pod"] = _rows_by_pod(rows, view)
    if view == "drift":
        out["executable"] = sum(1 for r in rows if isinstance(r, dict) and r.get("is_executable") is True)
        out["unlinked"] = sum(1 for r in rows if isinstance(r, dict) and r.get("unlinked") is True)
    if view == "secrets":
        out["cross_pod"] = sum(1 for r in rows if isinstance(r, dict) and r.get("cross_pod_spread") is True)
    return out


def _summary(data):
    counts = data.get("counts") if isinstance(data.get("counts"), dict) else {}
    out = {"status": _text(data.get("overall_status"), 30),
           "counts": {key: counts[key] for key in SUMMARY_COUNTS if type(counts.get(key)) is int}}
    engines = data.get("engines") if isinstance(data.get("engines"), list) else []
    if engines:
        out["engines"] = _count(_text(e.get("status"), 30) for e in engines if isinstance(e, dict))
        trouble = []
        for e in engines:
            if not isinstance(e, dict) or str(e.get("status") or "").lower() in ("ok", "complete", "completed", "success"):
                continue
            name = _text(e.get("engine_name"), 40)
            if name:
                item = {"name": name, "status": _text(e.get("status"), 30)}
                for key in ("error_count", "warning_count"):
                    if type(e.get(key)) is int and e[key] > 0:
                        item[key] = e[key]
                trouble.append(item)
        if trouble:
            out["engines_not_ok"] = trouble[:TOP]
    windows = data.get("capture_windows") if isinstance(data.get("capture_windows"), list) else []
    if windows:
        out["capture"] = [{"node": _text(w.get("node_name"), 60), "started": _text(w.get("started"), 40),
                           "finished": _text(w.get("finished"), 40), "clock": _text(w.get("clock_domain"), 30)}
                          for w in windows[:4] if isinstance(w, dict)]
    return out


def _lists(data, keys=None):
    found = {}
    for key in keys or [k for k, v in data.items() if isinstance(v, list)]:
        value = _get(data, key)
        if isinstance(value, list):
            found[key] = len(value)
    return found


def _pod(data, section):
    pod = data.get("pod") if isinstance(data.get("pod"), dict) else {}
    out = {"pod": {"label": pod_label(pod) or _text(pod.get("pod_uid"), 64), "uid": _text(pod.get("pod_uid"), 64),
                   "state": _text(pod.get("state"), 40), "dumps": pod.get("target_dump_count"),
                   "node": _text(pod.get("node_name"), 60)}}
    sections = [s for s in str(section).split(",") if s in POD_LISTS] if section else []
    out["section"] = ",".join(sections) if sections else None
    keys = [k for s in sections for k in POD_LISTS[s]] if sections else list(ALL_POD_LISTS)
    out["lists"] = _lists(data, keys)
    if not sections:
        for key in ("goroutines_total", "code_units_total"):
            if type(data.get(key)) is int:
                out["lists"][key] = data[key]
    if not sections or "net" in sections:
        relations = data.get("relations") if isinstance(data.get("relations"), list) else []
        if relations:
            own = out["pod"]["uid"]
            peers = []
            for rel in relations:
                if not isinstance(rel, dict):
                    continue
                src_is_me = own and rel.get("src_pod_uid") == own
                side = "dst_" if src_is_me or not own else "src_"
                peers.append(pod_label(rel, side) or _text(rel.get(side + "endpoint"), 60) or "(상대 미상)")
            out["peers"] = _count(peers)
        sockets = data.get("sockets") if isinstance(data.get("sockets"), list) else []
        if sockets:
            out["socket_protocols"] = _count(_text(s.get("protocol"), 20) for s in sockets if isinstance(s, dict))
    if not sections or "tree" in sections:
        procs = data.get("processes") if isinstance(data.get("processes"), list) else []
        comms = [_text((p.get("process") or {}).get("comm"), 40) for p in procs if isinstance(p, dict)]
        if comms:
            out["comms"] = _count(comms)
    if not sections or "drift" in sections:
        drift = data.get("drift_files") if isinstance(data.get("drift_files"), list) else []
        if drift:
            out["drift_kinds"] = _count(_text(d.get("drift_kind"), 40) for d in drift if isinstance(d, dict))
    if not sections or "boundary" in sections:
        for key in ("capture_window_start", "capture_window_end", "clock_domain"):
            if _text(data.get(key)):
                out.setdefault("boundary", {})[key] = _text(data.get(key), 40)
    return out


def technique_label(row) -> str | None:
    """T1036.005 Match Legitimate Name, from an attack row."""
    tech = row.get("technique") if isinstance(row, dict) else None
    if not isinstance(tech, dict):
        return _text(row.get("technique_id"), 20) if isinstance(row, dict) else None
    return " ".join(t for t in (_text(tech.get("id"), 20), _text(tech.get("name"), 60)) if t) or None


def _attack(rows):
    out = {"total": len(rows)}
    groups = {}
    statuses = [_text(r.get("status"), 30) for r in rows if isinstance(r, dict)]
    if any(statuses):
        groups["status"] = _count(statuses)
    techniques = [technique_label(r) for r in rows if isinstance(r, dict)]
    if any(techniques):
        groups["technique"] = _count(techniques)
    if groups:
        out["groups"] = groups
    if rows:
        out["by_pod"] = _rows_by_pod(rows, "attack")
    return out


def _between(data):
    relations = data.get("relations") if isinstance(data.get("relations"), list) else []
    out = {"total": len(relations)}
    kinds = [_text(r.get("relation_kind"), 40) for r in relations if isinstance(r, dict)]
    if kinds:
        out["groups"] = {"relation_kind": _count(kinds)}
        flows = [_text(r.get("flow_category"), 40) for r in relations if isinstance(r, dict)]
        if any(flows):
            out["groups"]["flow_category"] = _count(flows)
    for key in ("no_cross_link_nodes", "no_cross_link_pods"):
        if isinstance(data.get(key), list):
            out[key] = len(data[key])
    if type(data.get("hidden_infra_count")) is int:
        out["hidden_infra"] = data["hidden_infra_count"]
    return out


def _nodes(rows):
    out = {"total": len(rows)}
    for key, label in (("pod_count", "pods"), ("process_count", "processes"), ("poddump_count", "poddumps")):
        values = [r.get(key) for r in rows if isinstance(r, dict) and type(r.get(key)) is int]
        if values:
            out[label] = sum(values)
    return out


def _diff(data):
    pairs = data.get("pairs") if isinstance(data.get("pairs"), list) else []
    out = {"total": len(pairs), "mode": _text(data.get("mode"), 30)}
    if isinstance(data.get("unmatched_groups"), list):
        out["unmatched_groups"] = len(data["unmatched_groups"])
    diffs = [p.get("total_differences") for p in pairs if isinstance(p, dict) and type(p.get("total_differences")) is int]
    if diffs:
        out["differences"] = sum(diffs)
    return out


# ---- the page that is shown ------------------------------------------------
def page(view: str, data, offset: int, limit: int):
    """The shown slice of an ordered full result. Dict results page each list."""
    if isinstance(data, list):
        return order(view, data)[offset:offset + limit]
    if isinstance(data, dict):
        out = {}
        for key, value in data.items():
            if isinstance(value, list):
                out[key] = order(key, value)[offset:offset + limit]
            elif isinstance(value, dict) and view == "pod":
                out[key] = {k: (v[offset:offset + limit] if isinstance(v, list) else v) for k, v in value.items()}
            else:
                out[key] = value
        return out
    return data
