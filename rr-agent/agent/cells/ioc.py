def run(agent, decision):
    if not agent.state["run_id"]:
        return agent.need_run()
    result = agent.call("extract_iocs", {"run_id": agent.state["run_id"]})
    if decision.action == "extract_iocs" or result.get("status") == "error":
        return result
    items = result.get("items", result.get("data", []))
    if not isinstance(items, list) or not items:
        return {"status": "ok", "message": "외부 조회에 사용할 공개 지표가 없습니다.", "items": []}
    return agent.call("lookup_iocs", {"items": items, "run_id": agent.state["run_id"]})
