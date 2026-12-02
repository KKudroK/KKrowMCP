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
import re

from ..manual import (KIND_WORDS, KINDS, MAX_SCREENS, NEEDS, POD_SECTIONS, QUERY_VIEWS, RELATED_QUERIES, REMOVED_SCREENS,
                      VIEW_WORDS,
                      VIEWS)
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


def _word_in(word: str, text: str) -> bool:
    """A Korean word anywhere; an English word only where a word starts
    ("masquerad" in "masquerading", "connect" not in "disconnect")."""
    if word.isascii():
        return re.search(rf"(?<![a-z0-9_]){re.escape(word)}", text) is not None
    return word in text


def _names(text: str, kind: str) -> bool:
    """The question names this kind: one of its words, or its own name as a
    whole word ("http" is not in "httpd"; names of one or two letters only by word)."""
    if any(_word_in(word, text) for word in KIND_WORDS.get(kind, ())):
        return True
    return len(kind) > 2 and re.search(rf"(?<![a-z0-9_]){re.escape(kind.lower())}(?![a-z0-9_])", text) is not None


def _query_named(query: str, text: str) -> bool:
    """The search word came from the question (or a word of it did)."""
    query = query.lower()
    return query in text or any(len(word) >= 3 and word in text for word in query.replace("/", " ").split())


# Lists that cannot show a kind of drift or activity: a question that names
# one replaces them. Other screens stay and the named screen is added
# ("bioset으로 위장한 프로세스": processes shows the spoofed name, drift the
# identity_mismatch rows; 12-02 RS01 v13).
_OVERVIEWS = ("summary", "nodes", "pods", "diff", "timeline", "log")

# A function as rrudrok names it: main.main, net/http.(*Server).Serve,
# runtime.gcenable.gowrap1, a C symbol with an underscore, or an address.
_W = "A-Za-z0-9_"
_DOTTED = re.compile(rf"(?<![{_W}./*()])((?:[A-Za-z_][{_W}-]*/)*[A-Za-z_][{_W}]*(?:\.(?:\(\*?[{_W}]+\)|[{_W}]+))+"
                     rf"|0x[0-9a-fA-F]{{4,}})(?![{_W}./*()])")
_SYMBOL = re.compile(rf"(?<![{_W}./])([A-Za-z][{_W}]*_[{_W}]+)(?![{_W}./])")
_NOT_FUNCTION = re.compile(r"\.(?:so(?:\.\d+)*|preload|json|db|txt|log|py|sh|conf|yaml|yml)$", re.I)


def function_name(question: str) -> str | None:
    """The one function name or address in a code question, else None.
    Dotted names and addresses first; a bare C symbol (with _) only when there
    is none, since process names (stratum_miner) look the same."""
    for pattern in (_DOTTED, _SYMBOL):
        names = list(dict.fromkeys(m for m in pattern.findall(question or "") if not _NOT_FUNCTION.search(m)))
        if names:
            return names[0] if len(names) == 1 else None
    return None


# A pod section that already shows what a screen title names (pod-focused questions).
_SECTION_FOR = {"drift": "drift", "sessions": "sessions", "secrets": "secrets", "between": "net", "processes": "tree",
               "activities": "activities", "host-accesses": "host-access", "diff": "diff"}


def ground(plan: dict, question: str) -> dict:
    """Keep the plan to what the question says; note every change.

    Code does not choose the need. It removes a kind or a search word the
    question never said (the memo's last screen leaked memfd_fileless into
    "변조 흔적 전체 보여 줘"), fills in a kind the question names in its own
    words when the model left it out ("httpd로 이름을 바꾼" → identity_mismatch),
    and adds the screen whose title the question names when the model chose
    another ("세션" → sessions, not between). 12-01 RS04 run; screens rrudrok
    27204e2 removed (ATT&CK, chains) go to the nearest one, said on the screen."""
    text = (question or "").lower()
    changes = []
    screens = []
    for screen in plan["screens"]:
        screen = dict(screen)
        kind = screen.get("kind")
        if kind and not _names(text, kind):
            screen.pop("kind")
            changes.append(f"질문에 없는 종류 조건(kind={kind})은 빼고 조회")
        query = screen.get("query")
        if query and not _query_named(query, text):
            screen.pop("query")
            changes.append(f"질문에 없는 검색어({query})는 빼고 조회")
        if screen["view"] == "code" and "query" not in screen and (name := function_name(question)):
            screen["query"] = name
            changes.append(f"질문의 함수 이름으로 검색어 지정(query={name})")
        if screen["view"] in KINDS and "kind" not in screen:
            named = [k for k in KINDS[screen["view"]] if _names(text, k)]
            if len(named) == 1:
                screen["kind"] = named[0]
                changes.append(f"질문의 표현으로 종류 지정(kind={named[0]})")
        if screen not in screens:
            screens.append(screen)
    # A kind the question names in its own words, when no chosen screen can show
    # it: "httpd로 이름을 바꾼 프로세스" went to the pod list (12-01 EC2, v10 run).
    named_kinds = [(view, kind) for view, kinds in KINDS.items() for kind in kinds if _names(text, kind)]
    if len(named_kinds) == 1:
        view, kind = named_kinds[0]
        if not any(s["view"] == view for s in screens):
            new = {"view": view, "kind": kind}
            if len(screens) == 1 and screens[0]["view"] in _OVERVIEWS:
                changes.append(f"질문이 말한 종류를 보여 주는 화면으로 바꿈({screens[0]['view']} → {view}, kind={kind})")
                screens = [new]
            else:
                changes.append(f"질문이 말한 종류의 화면 추가({view}, kind={kind})")
                screens = [*screens[:MAX_SCREENS - 1], new]
    named_views = [view for view, words in VIEW_WORDS.items() if any(word in text for word in words)]
    if len(named_views) == 1:
        wanted = named_views[0]
        covered = any(s["view"] == wanted or (s["view"] == "pod" and s.get("section") == _SECTION_FOR.get(wanted))
                      for s in screens)
        if not covered:
            new = {"view": wanted}
            if wanted == "code" and (name := function_name(question)):
                new["query"] = name
            named = [k for k in KINDS.get(wanted, ()) if _names(text, k)]
            if len(named) == 1:
                new["kind"] = named[0]
            if len(screens) == 1:
                changes.append(f"질문이 말한 화면으로 바꿈({screens[0]['view']} → {wanted})")
                screens = [new]
            else:
                changes.append(f"질문이 말한 화면 추가({wanted})")
                screens = [new, *screens][:MAX_SCREENS]
    # A screen rrudrok no longer has: the nearest one, said on the screen
    # (also when the model already chose it: the analyst asked for the old one).
    for words, view, why in REMOVED_SCREENS:
        if any(_word_in(word, text) for word in words):
            if not any(s["view"] == view for s in screens):
                screens = [{"view": view}] if len(screens) == 1 else [{"view": view}, *screens][:MAX_SCREENS]
            changes.append(why)
    # A search for what rrudrok keeps under another name, next to the question's own words.
    for view, query, why, words in RELATED_QUERIES:
        new = {"view": view, "query": query}
        if any(word in text for word in words) and new not in screens and len(screens) < MAX_SCREENS:
            screens.append(new)
            changes.append(f"관련 검색어로 한 번 더 조회({view}, query={query}: {why})")
    grounded = dict(plan, screens=screens)
    if changes:
        grounded["adjusted"] = changes
    return grounded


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
        plan = ground(pick(agent.model, _base_messages(agent), request(agent.state, matched)),
                      agent.state.get("question", ""))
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
    result = query_fixed.run(agent, decision) if len(screens) == 1 else query_fixed.run_screens(agent, screens)
    if plan.get("adjusted") and result.get("status") == "ok":
        result = dict(result, adjusted=plan["adjusted"])
    return result
