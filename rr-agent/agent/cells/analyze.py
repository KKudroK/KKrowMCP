def run(agent, decision):
    action = decision.action or "start_analysis"
    if action == "get_status":
        if not agent.state["run_id"]:
            return agent.need_run()
        return agent.call("get_status", {"run_id": agent.state["run_id"]})
    case_id = agent.state["case_id"]
    if not case_id:
        return {"status": "clarification", "message": "분석할 case 이름을 알려 주세요. /case worker-a 로 선택할 수 있습니다."}
    checked = agent.call("check_case", {"case_id": case_id})
    if action == "check_case" or checked.get("status") in ("error", "invalid", "failed"):
        return checked
    return agent.call("start_analysis", {"case_id": case_id, "verify_hashes": False})
