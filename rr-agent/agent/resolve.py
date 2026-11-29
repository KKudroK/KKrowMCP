"""검사·매칭: the code step between the router and the cells. No model call.

The router says what the analyst meant; this step decides what it refers to:
- scope off/general: fixed reply, no tool.
- refs (#n): the actual item from the previous screen (memo), never a guess.
- mentions: names exactly as typed, matched against the real lists from the
  server. No match or several matches: ask back with the real names.
The screen for a result question is chosen later, inside the query cell.
"""
from __future__ import annotations

import re

from . import memo
from .router import _POD, check_selection

_SCOPE_REPLY = {
    "off": ("이 도구는 메모리 덤프 분석과 분석 서버 관리만 다룹니다. 덤프 목록, 분석 실행, 결과 조회, "
            "외부 평판 조회, 보고서 중에서 원하시는 것을 말씀해 주세요."),
    "general": ("일반 개념 설명은 지원하지 않습니다. 이번 덤프에서 확인하고 싶은 내용으로 물어봐 주세요. "
                "(예: 'memfd 흔적이 있어?', '이 파드가 누구랑 통신했어?')"),
}
_WHAT = {"case": ("덤프", "/case 이름"), "run": ("분석 결과(run)", "/use RUN_ID"), "pod": ("파드", "/pod namespace/name")}
_MIN_PARTIAL = 4  # shorter typed names must match exactly (no 'a' → everything)


def _norm(text: str) -> str:
    return re.sub(r"[\s_\-.]+", "", text.casefold())


_CUT = re.compile(r"(?:…|\.\.\.)$")


def match(said: str, candidates: list[str]) -> tuple[str | None, list[str]]:
    """(unique hit or None, candidates that matched at the deciding step).

    A name pasted from a shortened screen line ("…" or "...") is matched by
    the part before the cut."""
    said = _CUT.sub("", said.strip()).strip()
    if not said or not candidates:
        return None, []
    if said in candidates:
        return said, [said]
    key = _norm(said)
    if not key:
        return None, []
    for test, partial in ((lambda c: _norm(c) == key, False),
                          (lambda c: _norm(c).startswith(key), True),
                          (lambda c: key in _norm(c), True)):
        found = [c for c in candidates if test(c)]
        if not found:
            continue
        if len(found) == 1 and (not partial or len(key) >= _MIN_PARTIAL):
            return found[0], found
        return None, found
    return None, []


def _pods(agent) -> list[str]:
    run_id = agent.state.get("run_id")
    if not run_id:
        return []
    catalog = agent.state.setdefault("catalog", {"cases": None, "runs": None, "pods": {}})
    pods = catalog.setdefault("pods", {})
    if run_id not in pods:
        try:
            result = agent.service.call("get_result", {"run_id": run_id, "view": "pods", "limit": 100, "offset": 0})
        except Exception:
            result = {}
        envelope = result.get("evidence") if isinstance(result, dict) else None
        rows = envelope.get("data") if isinstance(envelope, dict) and isinstance(envelope.get("data"), list) else []
        pods[run_id] = [p for p in (memo._pod(row) for row in rows if isinstance(row, dict)) if p]
    return pods[run_id]


def said_in(said: str, question: str) -> bool:
    """A mention must be something the analyst actually typed in this question.

    The router is told to copy names from the question only; a name it took
    from the memo (the current run, a recent one) is not a new choice."""
    key = _norm(_CUT.sub("", said.strip()))
    return bool(key) and key in _norm(question)


def _candidates(agent, kind: str, refresh=False) -> list[str]:
    if kind == "pod":
        return _pods(agent)
    catalog = memo.load_catalog(agent, refresh=refresh)
    if kind == "case":
        return list(catalog.get("cases") or [])
    return [row["run_id"] for row in catalog.get("runs") or []]


def _ask(kind: str, said: str, found: list[str], known: list[str]) -> dict:
    noun, command = _WHAT[kind]
    shown = memo.clean(said, 80)
    if found:
        listed = ", ".join(found[:10])
        text = f"'{shown}'에 해당하는 {noun}이(가) 여러 개입니다: {listed}. 하나를 골라 다시 말씀해 주세요."
    elif known:
        listed = ", ".join(known[:10]) + (f" 외 {len(known) - 10}개" if len(known) > 10 else "")
        text = f"'{shown}' {noun}을(를) 찾지 못했습니다. 있는 {noun}: {listed}. 이름을 넣어 다시 말씀하거나 {command} 로 골라 주세요."
    else:
        text = f"'{shown}' {noun}을(를) 찾지 못했고, 지금 고를 수 있는 {noun}이(가) 없습니다."
        if kind == "case":
            text += " 서버의 dumps 폴더(config.toml [paths].dumps)나 [cases] 등록을 확인해 주세요."
    return {"status": "clarification", "message": text}


def _select(agent, kind: str, value: str) -> None:
    state = agent.state
    if kind == "case":
        if state["case_id"] != value:
            state["run_id"] = None
            state["focus"] = {}
            state["evidence"] = []
            memo.reset_screen(state)
        state["case_id"] = value
    elif kind == "run":
        if state["run_id"] != value:
            state["focus"] = {}
            state["evidence"] = []
            memo.reset_screen(state)
            runs = (state.get("catalog") or {}).get("runs") or []
            owner = next((row.get("case_id") for row in runs if row["run_id"] == value), None)
            if owner:
                state["case_id"] = owner
        state["run_id"] = value
    elif kind == "pod":
        state["focus"]["pod"] = value


def resolve(agent, decision):
    """Return (decision, early_result). early_result ends the turn before any cell."""
    if decision.scope != "project":
        return decision, {"status": "ok", "message": _SCOPE_REPLY.get(decision.scope, _SCOPE_REPLY["off"])}
    targets = {"items": [], "iocs": [], "evidence_ids": [], "understood": decision.understood}
    items = {item.get("ref"): item for item in (agent.state.get("memo") or {}).get("items", [])}
    for ref in decision.refs:
        item = items.get(ref)
        if item is None:
            return decision, {"status": "clarification",
                              "message": f"직전 화면에 {ref} 항목이 없습니다. 가리키는 항목을 다시 말씀해 주세요."}
        targets["items"].append(item)
        target = item.get("target") or {}
        if target.get("evidence_id"):
            targets["evidence_ids"].append(target["evidence_id"])
        if target.get("ioc"):
            targets["iocs"].append(target["ioc"])
        for kind in ("case", "run", "pod"):
            if target.get(kind):
                _select(agent, kind, check_selection(kind, target[kind]))
    question = agent.state.get("question") or ""
    for kind in ("case", "run", "pod"):
        said = decision.mentions.get(kind)
        if not said or not said_in(said, question):
            continue
        if kind == "pod" and not agent.state.get("run_id"):
            return decision, agent.need_run()
        known = _candidates(agent, kind)
        hit, found = match(said, known)
        if hit is None and not found and kind != "pod":
            known = _candidates(agent, kind, refresh=True)  # added outside this session?
            hit, found = match(said, known)
        if hit is None and kind == "pod" and not known and _POD.fullmatch(said):
            hit = said  # pod list unavailable: keep the old format-checked behaviour
        if hit is None:
            return decision, _ask(kind, said, found, known)
        if hit != said:
            # Not typed exactly: say which real name was used.
            targets.setdefault("matched", []).append(
                f"'{memo.clean(said, 80)}' → {hit} ({_WHAT[kind][0]})")
        _select(agent, kind, check_selection(kind, hit))
    if decision.mentions.get("ioc") and said_in(decision.mentions["ioc"], question):
        targets["iocs"].append(decision.mentions["ioc"])
    agent.targets = targets
    return decision, None
