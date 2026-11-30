"""Fixed screens: one rrudrok view per call, selectors checked by the cell."""
from ..router import VIEWS, RouteDecision, safe_text

_SELECTORS = ("kind", "query", "section")


def _which_pod(agent):
    """Ask with the real pod names (each once) instead of a fixed example."""
    from ..resolve import _pods
    pods = _pods(agent)
    if not pods:
        return {"status": "clarification", "message": "어떤 파드를 볼까요? /pod namespace/name 으로 선택할 수 있습니다."}
    shown = ", ".join(pods[:10]) + (f" 외 {len(pods) - 10}개" if len(pods) > 10 else "")
    return {"status": "clarification",
            "message": f"어떤 파드를 볼까요? 있는 파드: {shown}. 이름을 넣어 다시 말씀하거나 /pod namespace/name 으로 골라 주세요."}


def run(agent, decision):
    if not agent.state["run_id"]:
        return agent.need_run()
    if decision.view not in VIEWS:
        raise ValueError("Unsupported fixed view")
    from ..screens import ROWS
    # The screen numbers ROWS rows; the digest counts the whole result anyway.
    args = {"run_id": agent.state["run_id"], "view": decision.view, "limit": ROWS, "offset": 0}
    for key in _SELECTORS:
        value = decision.filters.get(key)
        if value:
            args[key] = value
    # A pod the analyst named or pointed at was matched into focus by resolve
    # (its UID when known: names repeat).
    if agent.state["focus"].get("pod") and decision.view not in ("summary", "pods", "diff", "nodes"):
        args["pod"] = agent.state["focus"]["pod"]
    if decision.view == "pod" and "pod" not in args:
        return _which_pod(agent)
    result = agent.call("get_result", args)
    if "pod" in args and isinstance(result.get("evidence"), dict):
        # Shown on the screen: which pod this result was narrowed to, by name.
        result["evidence"]["scope"] = {"pod": agent.state["focus"].get("pod_label") or args["pod"]}
    return result


def run_screens(agent, screens):
    """need=show with several screens: each one as it is, side by side, no CodeAct.

    One result with every envelope in screen order; the memo numbers their
    rows the same way. A screen that failed is listed, never dropped quietly."""
    results = []
    for screen in screens:
        decision = RouteDecision("query", view=screen["view"],
                                 filters={key: screen[key] for key in _SELECTORS if screen.get(key)})
        result = run(agent, decision)
        if result.get("status") == "clarification":
            return result  # e.g. which pod: one question, before any partial answer
        results.append((screen, result))
    shown = [(screen, result) for screen, result in results
             if result.get("status") == "ok" and isinstance(result.get("evidence"), dict)]
    if not shown:
        return results[0][1]
    combined = {"status": "ok", "evidence": [result["evidence"] for _, result in shown],
                "views": [screen["view"] for screen, _ in shown]}
    failed = [{"view": screen["view"], "status": result.get("status"),
               "error": safe_text(str(result.get("error") or ""))[:200]}
              for screen, result in results if (screen, result) not in shown]
    if failed:
        combined["failed"] = failed
    return combined
