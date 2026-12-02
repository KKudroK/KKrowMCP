"""Fixed screens: one rrudrok view per call, selectors checked by the cell."""
from ..manual import POD_VIEWS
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
    # (its UID when known: names repeat). A question that asks for the whole
    # run, without naming a pod itself, is not narrowed by a pod picked earlier.
    focus = agent.state["focus"].get("pod")
    whole_run = bool(focus) and _asks_whole_run(agent)
    # Only views that rrudrok narrows by pod (--pod) get the selected pod.
    if focus and not whole_run and (decision.view in POD_VIEWS or decision.view == "pod"):
        args["pod"] = focus
    if decision.view == "pod" and "pod" not in args:
        return _which_pod(agent)
    unit = (getattr(agent, "targets", None) or {}).get("code_unit")
    if decision.view == "code" and isinstance(unit, dict) and unit.get("unit"):
        # "2번 코드 보여 줘" after a list of functions: that function, in that process.
        args.pop("query", None)
        args["unit"] = unit["unit"]
        if type(unit.get("pid")) is int:
            args["pid"] = unit["pid"]
    result = agent.call("get_result", args)
    if decision.view == "code" and "unit" not in args:
        result = _code_by_process(agent, args, result)
    if "pod" in args and isinstance(result.get("evidence"), dict):
        # Shown on the screen: which pod this result was narrowed to, by name.
        result["evidence"]["scope"] = {"pod": agent.state["focus"].get("pod_label") or args["pod"]}
    elif whole_run and decision.view in POD_VIEWS and isinstance(result.get("evidence"), dict):
        result["evidence"]["scope"] = {"whole_run": agent.state["focus"].get("pod_label") or focus}
    return result


def _code_by_process(agent, args, result):
    """Same function name in several processes: the question names one of
    them ("stratum_miner의 main.main") → that process's function."""
    env = result.get("evidence") if isinstance(result, dict) else None
    if not isinstance(env, dict) or type((env.get("digest") or {}).get("same_name")) is not int:
        return result
    question = (agent.state.get("question") or "").lower()
    rows = [r for r in env.get("data") or [] if isinstance(r, dict)]
    named = {(r.get("comm"), r.get("host_pid")) for r in rows
             if isinstance(r.get("comm"), str) and len(r["comm"]) >= 3 and r["comm"].lower() in question
             and type(r.get("host_pid")) is int}
    if len(named) != 1:
        return result
    comm, pid = named.pop()
    again = agent.call("get_result", dict(args, pid=pid))
    if isinstance(again.get("evidence"), dict):
        targets = getattr(agent, "targets", None)
        if isinstance(targets, dict):
            targets.setdefault("matched", []).append(f"같은 이름 함수 중 {comm}(pid {pid})의 함수")
        return again
    return result


def _asks_whole_run(agent) -> bool:
    from ..manual import WHOLE_RUN_WORDS
    if (getattr(agent, "targets", None) or {}).get("pod_named"):
        return False  # "api-gateway 세션 전체": the pod this question names
    question = (agent.state.get("question") or "").lower()
    return any(word in question for word in WHOLE_RUN_WORDS)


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
