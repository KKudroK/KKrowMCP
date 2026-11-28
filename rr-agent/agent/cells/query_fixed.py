from ..router import VIEWS


def run(agent, decision):
    if not agent.state["run_id"]:
        return agent.need_run()
    if decision.view not in VIEWS:
        raise ValueError("Unsupported fixed view")
    args = {"run_id": agent.state["run_id"], "view": decision.view, "limit": 30, "offset": 0}
    for key in ("kind", "query", "section"):
        value = decision.filters.get(key)
        if value:
            args[key] = value
    # A pod the analyst named or pointed at was matched into focus by resolve.
    if agent.state["focus"].get("pod") and decision.view not in ("summary", "pods", "diff"):
        args["pod"] = agent.state["focus"]["pod"]
    if decision.view == "pod" and "pod" not in args:
        return {"status": "clarification", "message": "어떤 Pod를 볼까요? /pod namespace/name 으로 선택할 수 있습니다."}
    return agent.call("get_result", args)
