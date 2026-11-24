"""Only terminal/application input may resolve an approval."""


def approval_prompt(approval: dict) -> str:
    import json
    return ("[승인] " + str(approval.get("action", "작업")) + "\n" +
            json.dumps(approval.get("details", {}), ensure_ascii=False, indent=2) + "\n실행할까요? [y/N] ")


def interrupt_for_approval(approval: dict) -> bool:
    from langgraph.types import interrupt
    response = interrupt({"approval": approval})
    # Strings such as 'approved', dictionaries supplied by a model, etc. are
    # never interpreted as terminal consent.
    return response is True
