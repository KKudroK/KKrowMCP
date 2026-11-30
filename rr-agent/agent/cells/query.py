"""결과 조회 칸: the model decides what the question needs, code runs it.

The router only says "this is a result question". The tool choice continues
the router's own conversation: same fixed prefix (both manuals, both rule
sets, examples), the memo, the question and the router's answer as the model
wrote it, then one short [도구 고르기] request. The model server has already
read everything but that request, so it only reads a few dozen tokens.

The model answers two things, in this order:
- screens: 1-3 analyzer commands (rrudrok show screens) with optional selectors
- need: show (the chosen screens, as they are, answer the question; also
  several screens or a comparison screen such as diff/between) or
  investigate (follow a target from one screen into another, or combine
  values across screens to judge a reason or a ranking)

Commands come first (11-30): what to look at is the easier choice, and
investigate needs at least two commands to follow or combine. A plan with one
command is shown as it is: "memfd 흔적 있어?" took CodeAct 5 minutes for an
answer one screen gives (11-29 EC2). Code then runs show as fixed screens
(no model writes their text) and investigate as CodeAct, with the screens and
their digests as its starting point. Code never guesses the need from the
question words.
The prompt avoids the word 분석 for this choice: it is everywhere else in the
Korean prompt, and a choice called 분석 drew every answer to it (11-28 EC2).
"""
from __future__ import annotations

import json

from ..manual import KINDS, MAX_SCREENS, NEEDS, POD_SECTIONS, QUERY_VIEWS, VIEWS
from ..router import NO_VIEW, ModelError, RouteDecision

SHOW, INVESTIGATE = NEEDS
SELECTORS = ("kind", "query", "section")
_ALL_KINDS = sorted({kind for kinds in KINDS.values() for kind in kinds})


def schema() -> dict:
    screen = {"type": "object", "additionalProperties": False, "required": ["view"],
              "properties": {"view": {"type": "string", "enum": list(VIEWS)},
                             "kind": {"type": "string", "enum": _ALL_KINDS},
                             "query": {"type": "string", "minLength": 1, "maxLength": 80},
                             "section": {"type": "string", "enum": list(POD_SECTIONS)}}}
    # Commands first, then the need: investigate is for two or more commands.
    return {"type": "object", "additionalProperties": False, "required": ["screens", "need"],
            "properties": {"screens": {"type": "array", "minItems": 1, "maxItems": MAX_SCREENS, "items": screen},
                           "need": {"type": "string", "enum": list(NEEDS)}}}


def _screen(item) -> dict:
    """One screen, keeping only the selectors rrudrok accepts for it."""
    if not isinstance(item, dict) or set(item) - {"view", *SELECTORS}:
        raise ValueError("Unexpected screen fields")
    view = item.get("view")
    if view not in VIEWS:
        raise ValueError("Invalid query plan")
    screen = {"view": view}
    kind, query, section = item.get("kind"), item.get("query"), item.get("section")
    if isinstance(kind, str) and kind in KINDS.get(view, ()):
        screen["kind"] = kind
    if (isinstance(query, str) and view in QUERY_VIEWS and 0 < len(query) <= 80
            and not query.startswith("-") and not any(ord(c) < 32 for c in query)):
        screen["query"] = query
    if isinstance(section, str) and view == "pod" and section in POD_SECTIONS:
        screen["section"] = section
    return screen


def parse_plan(raw: str) -> dict:
    """Validate the model's choice; reject a broken plan instead of guessing."""
    value = json.loads(raw)
    if not isinstance(value, dict) or set(value) != {"need", "screens"}:
        raise ValueError("Unexpected plan fields")
    if value["need"] not in NEEDS:
        raise ValueError("Invalid need")
    if not isinstance(value["screens"], list) or not 1 <= len(value["screens"]) <= MAX_SCREENS:
        raise ValueError("Invalid screens")
    screens = []
    for item in value["screens"]:
        screen = _screen(item)
        if screen not in screens:
            screens.append(screen)
    need = value["need"]
    plan = {"need": need, "mode": "codeact" if need == INVESTIGATE else "fixed", "screens": screens}
    if need == INVESTIGATE and len(screens) < 2:
        # One command has nothing to follow or combine: show it as it is.
        plan.update(need=SHOW, mode="fixed", asked=INVESTIGATE)
    return plan


def describe(screen: dict) -> str:
    """drift(kind=memfd_fileless): one screen as plain text for prompts and logs."""
    extra = ", ".join(f"{key}={screen[key]}" for key in SELECTORS if screen.get(key))
    return screen["view"] + (f"({extra})" if extra else "")


def request(state: dict, matched=None) -> str:
    """The short follow-up turn: only what changed after the router answered."""
    from ..memo import clean
    focus = (state.get("focus") or {}).get("pod_label") or (state.get("focus") or {}).get("pod")
    lines = ["[도구 고르기] 바로 위 질문에 쓸 화면을 도구 고르기 규칙에 따라 고른다. screens와 need만 쓴다.",
             "[현재 선택] run={} pod={}".format(clean(state.get("run_id"), 40) if state.get("run_id") else "없음",
                                            clean(focus, 60) if focus else "없음")]
    if matched:
        lines.append("[이름 확인] " + ", ".join(clean(m, 80) for m in list(matched)[:3]))
    return "\n".join(lines)


def pick(model, base_messages: list[dict], request_text: str) -> dict:
    """One model call that continues the router conversation."""
    messages = [*base_messages, {"role": "user", "content": request_text}]
    return parse_plan(model.chat(messages, schema()))


def _base_messages(agent) -> list[dict]:
    router = agent.router
    question = agent.state["question"]
    turn = getattr(router, "last_turn", None)
    if isinstance(turn, dict) and turn.get("question") == question:
        return turn["messages"]
    # No router answer for this question (tests, direct calls): same prefix,
    # memo and question; only the router's answer is missing.
    return router.messages(question, agent.state)


def _record(agent, decision, mode, view, filters):
    """The cell's choice on this turn's decision and on the one the memo reads.

    With LangGraph the cell gets a copy of the router decision."""
    targets = [decision]
    remembered = getattr(agent, "_decision", None)
    if remembered is not None and remembered is not decision:
        targets.append(remembered)
    for target in targets:
        target.mode, target.view, target.filters = mode, view, dict(filters)


def run(agent, decision):
    from . import query_codeact, query_fixed
    if not agent.state["run_id"]:
        return agent.need_run()
    # Already decided (offline keyword router, explicit callers, tests).
    if decision.mode == "codeact":
        return query_codeact.run(agent, decision)
    if decision.view in VIEWS:
        return query_fixed.run(agent, decision)
    if agent.offline:
        return {"status": "clarification",
                "message": "어떤 결과를 볼까요? 요약, 파드 목록, 변조 흔적, 통신, 세션, 타임라인 중에서 알려 주세요."}
    matched = (getattr(agent, "targets", None) or {}).get("matched")
    step = getattr(agent, "step", None)
    if callable(step):
        step("분석기 명령 고르는 중 (모델)")
    try:
        plan = pick(agent.model, _base_messages(agent), request(agent.state, matched))
    except ModelError:
        raise  # the model is unavailable; CodeAct would fail the same way
    except (ValueError, TypeError, KeyError):
        plan = {"need": INVESTIGATE, "mode": "codeact", "screens": [], "invalid": True}
    agent.query_plan = plan
    if plan["mode"] == "codeact":
        _record(agent, decision, "codeact", NO_VIEW, {})
        # The planned screens first: their digests are CodeAct's starting point.
        seed = []
        for screen in plan["screens"]:
            screen_decision = RouteDecision("query", view=screen["view"],
                                            filters={key: screen[key] for key in SELECTORS if screen.get(key)})
            result = query_fixed.run(agent, screen_decision)
            if result.get("status") == "ok" and isinstance(result.get("evidence"), dict):
                seed.append(result)
        return query_codeact.run(agent, decision, seed=seed)
    screens = plan["screens"]
    first = screens[0]
    _record(agent, decision, "fixed", first["view"], {key: first[key] for key in SELECTORS if first.get(key)})
    if len(screens) == 1:
        return query_fixed.run(agent, decision)
    return query_fixed.run_screens(agent, screens)
