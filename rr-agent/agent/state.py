from typing import TypedDict


class AgentState(TypedDict):
    question: str
    route: str | None
    case_id: str | None
    run_id: str | None
    focus: dict
    evidence: list[dict]
    pending: dict | None
    turns: list[dict]


def initial_state() -> AgentState:
    return {"question": "", "route": None, "case_id": None, "run_id": None,
            "focus": {}, "evidence": [], "pending": None, "turns": []}
