"""Check and render each cell's result from its structured values."""
from __future__ import annotations

import json
import math
import re

from .approve import approval_prompt
from .evidence import semantic_selector
from .presentation import render_result
from .router import safe_text

_REFERENCE = re.compile(r"(?<![A-Za-z0-9])(?:[DCS]-[A-Za-z0-9_-]+|E-[a-f0-9]{16})(?![A-Za-z0-9])")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_FACT = re.compile(
    r"(?<![0-9.])\d{1,3}(?:\.\d{1,3}){3}(?![0-9.])"            # IPv4
    r"|(?<![0-9A-Fa-f])[0-9a-fA-F]{32,64}(?![0-9A-Fa-f])"       # file hashes
    r"|[A-Za-z0-9][A-Za-z0-9_.:/-]*[-_.:/][A-Za-z0-9_.:/-]*[A-Za-z0-9]"  # names, keys, ids
    r"|(?<![0-9.])\d+(?:\.\d+)?(?![0-9])"                       # numbers
    r"|(?<![A-Za-z])[A-Z]{3,}(?![A-Za-z])")                      # verdict-like capitals
# Generic words a correct Korean answer may use without them being in the data.
_GENERIC = {"IP", "IPV4", "IPV6", "PID", "DNS", "URL", "TLS", "HTTP", "HTTPS", "JSON", "CPU", "RAM",
            "GIB", "MIB", "KIB", "IOC", "API", "SHA256", "SHA1", "MD5", "TCP", "UDP", "K8S", "MCP",
            "ISF", "LLM", "PDF", "HTML", "SQL", "AS", "ID", "UTC", "KST"}
# Strong claims are allowed only when the result itself carries that wording.
_CLAIMS = {"확정": ("confirm", "확정"), "확실": (), "입증": (), "증명": ("prove",), "명백": (),
           "틀림없": (), "검증": ("verif", "검증"), "악성": ("malicious", "악성"), "침해": ("compromis", "침해"),
           "confirmed": ("confirm",), "verified": ("verif",), "proven": ("prove",), "definitely": (),
           "certainly": ()}
_QUERY_FAILED_NOTE = "조회에 실패한 것이라 '결과 없음'으로 판단하면 안 됩니다."
# A question that asks whether something exists, or how many: the router's
# plan says so (plan.ask); these endings are the fallback without a model.
_ASKS_EXISTS = re.compile(r"있(?:어|나|니|나요|어요|습니까|는지|을까)\s*[?？]?\s*$|\bany\b|\bexist", re.I)
_ASKS_COUNT = re.compile(r"몇\s*(?:개|건|명|번|곳)|how many", re.I)


def first_line(question: str, plan: dict | None, result: dict) -> str | None:
    """The answer to an existence or count question, before the rows that show it.

    Written by code from the whole-result counts (digest), never by the
    model: "helper 프로세스 있어?" got only the process list (12-03)."""
    if result.get("status") not in ("ok", "limited") or result.get("grounded_conclusion"):
        return None
    ask = (plan or {}).get("ask")
    if ask not in ("exists", "count"):
        ask = "count" if _ASKS_COUNT.search(question or "") else "exists" if _ASKS_EXISTS.search(question or "") else None
    if ask is None:
        return None
    envelopes = result.get("evidence")
    envelopes = [envelopes] if isinstance(envelopes, dict) else envelopes if isinstance(envelopes, list) else []
    from .screens import TITLES, display_rows, line
    counts = []
    for env in envelopes:
        digest = env.get("digest") if isinstance(env, dict) else None
        if not isinstance(digest, dict) or type(digest.get("total")) is not int or env.get("view") in ("summary", "pod"):
            return None
        lower_bound = bool(digest.get("partial") and not digest.get("known_total")) or bool(env.get("truncated"))
        counts.append((TITLES.get(env.get("view"), env.get("view")), digest["total"], lower_bound, env))
    if not counts:
        return None
    unsure = result.get("status") == "limited" or bool(result.get("failed"))

    def amount(total, lower):
        return f"{total}건 이상" if lower else f"{total}건"

    if ask == "count":
        text = " · ".join(f"{title} {amount(total, lower)}" for title, total, lower, _ in counts) + "입니다."
        return text + (" 일부 조회에 제한이 있었습니다." if unsure else "")
    found = [(title, total, lower, env) for title, total, lower, env in counts if total > 0]
    if found:
        text = "네, " + " · ".join(f"{title} {amount(total, lower)}" for title, total, lower, _ in found) + " 있습니다."
        if len(found) == 1:
            rows = [row for _, row in display_rows(found[0][3])]
            if rows:
                text += " 첫 항목: " + line(found[0][3].get("view"), rows[0])
        return text
    if unsure or any(lower for _, _, lower, _ in counts):
        return "이 조건으로는 찾지 못했지만, 일부만 확인한 결과라 없다고 단정할 수 없습니다."
    return "아니요, 이 조건으로 확인된 항목이 없습니다."  # the screen adds the collection-scope caution

_MODEL_ERRORS = {
    "timeout": "모델 응답이 제한 시간 안에 오지 않았습니다. CPU에서는 첫 질문에 모델을 올리느라 오래 걸릴 수 있으니 잠시 뒤 다시 물어봐 주세요.",
    "connection": "모델 서버(Ollama)에 연결하지 못했습니다. 서버에서 `systemctl status ollama`로 실행 중인지 확인해 주세요.",
    "memory": "모델을 돌릴 메모리가 부족합니다. 다른 작업을 줄이거나 Ollama 메모리 한도를 확인해 주세요.",
    "context": "질문과 결과가 모델 입력 한도를 넘었습니다. 범위를 좁혀서 다시 물어봐 주세요.",
    "token_limit": "모델 출력이 길이 한도에서 잘렸습니다. 범위를 좁혀서 다시 물어봐 주세요.",
    "tool_protocol": "모델 출력 형식을 해석하지 못했습니다. 같은 질문을 한 번 더 해 주세요.",
}


def _q(value):
    return f"'{value}'" if isinstance(value, str) and _NAME.fullmatch(value) else "(이름 확인 불가)"


def _not_found(ctx):
    from .korean import josa
    if ctx["route"] in ("query", "report", "ioc") and ctx["run"]:
        return f"선택한 분석 결과 {josa(_q(ctx['run']), '을', '를')} 찾을 수 없습니다. '분석 목록'으로 확인한 뒤 /use RUN_ID로 골라 주세요."
    if ctx["case"]:
        return f"{_q(ctx['case'])} 덤프를 찾을 수 없습니다. '덤프 목록'으로 등록된 이름을 확인한 뒤 그 이름으로 다시 말씀해 주세요."
    return "요청한 대상을 찾을 수 없습니다. '덤프 목록'이나 '분석 목록'으로 이름을 확인해 주세요."


# (pattern on the service error text, fixed message builder). Order matters.
_RULES = (
    (r"No such file or directory|does not exist|FileNotFound|Errno 2", _not_found),
    (r"Invalid opaque case/run identifier|Invalid logical target|Target must be a logical name|Invalid Pod target",
     lambda c: "그 이름은 덤프·분석 결과·파드 이름으로 쓸 수 없습니다. 영문, 숫자, - _ . 만 쓸 수 있고 경로는 넣을 수 없습니다."),
    (r"outside the configured root|Symlinks and junctions",
     lambda c: "허용된 폴더 밖이거나 링크로 연결된 경로라서 열지 않았습니다. 덤프는 dumps 폴더 안에 실제 폴더로 두어야 합니다."),
    (r"Registered case file is missing",
     lambda c: f"config.toml에 등록된 {_q(c['case'])} 덤프의 case.json 파일이 없습니다. [cases] 설정의 경로를 확인해 주세요."),
    (r"Expected one ISF",
     lambda c: f"{_q(c['case'])} 덤프의 kernel 폴더에는 ISF 파일이 하나만 있어야 합니다. 없거나 여러 개면 case.json을 따로 등록해 주세요."),
    (r"Run has no analysis\.db",
     lambda c: f"분석 결과 {_q(c['run'])}에 analysis.db가 없습니다. 분석이 끝나지 않았거나 실패했을 수 있으니 '분석 목록'으로 상태를 확인해 주세요."),
    (r"Inputs changed after preview",
     lambda c: "승인을 묻는 사이 입력 파일이 바뀌어 분석을 시작하지 않았습니다. 다시 요청해 주세요."),
    (r"Cleanup targets changed",
     lambda c: "정리할 파일 목록이 바뀌어 실행하지 않았습니다. 다시 요청해 주세요."),
    (r"Approval is unknown or already consumed",
     lambda c: "이미 처리됐거나 만료된 승인입니다. 필요하면 처음부터 다시 요청해 주세요."),
    (r"Query evidence before creating a report|requires stored evidence",
     lambda c: "보고서에 넣을 근거가 아직 없습니다. 먼저 요약이나 파드 목록 같은 결과를 하나 이상 조회해 주세요."),
    (r"Choose 1\.\.100 observed indicators|At most 100 indicators",
     lambda c: "외부 조회는 한 번에 1~100개 지표만 보낼 수 있는데, 지금 조회 대상이 그 범위를 벗어났습니다."),
    (r"IOC must be an observed public indicator|IOC must be a public",
     lambda c: "이번 분석에서 관측된 공개 IP·도메인·해시만 외부 조회할 수 있습니다."),
    (r"Unsupported rrudrok view|does not accept a query|requires query|does not support kind|Invalid pod section|requires an explicit baseline|Invalid host PID",
     lambda c: "이 화면에서는 그 조건을 쓸 수 없습니다. 조건을 빼거나 다른 화면으로 물어봐 주세요."),
    (r"Invalid row limit|Invalid offset|Invalid pagination",
     lambda c: "조회 범위(개수·시작 위치) 값이 허용 범위를 벗어났습니다."),
    (r"rrudrok query timed out",
     lambda c: "rrudrok 조회가 제한 시간을 넘었습니다. 파드나 개수로 범위를 좁히거나 config.toml [limits].query_timeout_s를 늘려 주세요."),
    (r"rrudrok executable is unavailable",
     lambda c: "서버에서 rrudrok 실행 파일을 찾지 못했습니다. config.toml [paths].rrudrok 경로를 확인해 주세요."),
    (r"exceeds configured raw result limit",
     lambda c: "결과가 너무 커서 읽지 않았습니다. 파드나 개수로 범위를 좁혀서 다시 물어봐 주세요."),
    (r"Analysis incomplete",
     lambda c: "분석 결과가 아직 다 저장되지 않았습니다"
               + ". 분석이 끝났는지 상태를 확인하고, 끝났는데도 같으면 그 rrudrok 버전으로 다시 분석해야 합니다."),
    # A result written by an older rrudrok (12-02 EC2: every v10 run after 27204e2).
    (r"Catalog schema v(\d+) is not supported",
     lambda c: "이 분석 결과(run)는 예전 rrudrok"
               + (f"(스키마 v{m.group(1)})" if (m := re.search(r"schema v(\d+)", c["raw"])) else "")
               + "로 만든 것이라 지금 서버의 rrudrok으로는 읽지 못합니다. 같은 덤프를 다시 분석한 run을 골라 주세요."),
    # A view this rrudrok does not have (capabilities, or an older binary).
    (r"unrecognized subcommand",
     lambda c: "서버의 rrudrok에는 이 조회가 없습니다"
               + (f"(show {m.group(1)})" if (m := re.search(r"unrecognized subcommand '([\w-]+)'", c["raw"])) else "")
               + ". 다른 화면으로 물어보거나, 이 조회가 있는 rrudrok으로 바꿔야 합니다."),
    (r"unsupported_filter|is not applicable to `show",
     lambda c: "이 화면은 그 조건(파드·노드·PID)으로 좁힐 수 없습니다. 조건 없이 다시 물어봐 주세요."),
    (r"Code unit '[^']*' not found",
     lambda c: "그 이름이나 주소의 함수를 복원 결과에서 찾지 못했습니다. 함수 목록(예: 함수 목록 보여 줘)에서 이름을 확인해 주세요."),
    # case.json written for another rrudrok version (12-01: the Drive case.json had node, k8s_node_name, ...).
    (r"unknown field `",
     lambda c: "case.json 형식이 서버의 rrudrok 버전과 맞지 않습니다"
               + (f": 모르는 항목 {m.group(1)}" if (m := re.search(r"unknown field `([^`]+)`", c["raw"])) else "")
               + (f". 쓸 수 있는 항목: {', '.join(re.findall(r'`([^`]+)`', c['raw'].split('expected', 1)[1])[:8])}"
                  if "expected" in c["raw"] else "")
               + ". 노드 항목을 이 형식으로 고친 case.json을 따로 만들고 원본은 보관해 주세요."),
    (r"missing field `",
     lambda c: "case.json에 꼭 있어야 하는 항목이 빠졌습니다"
               + (f": {m.group(1)}" if (m := re.search(r"missing field `([^`]+)`", c["raw"])) else "")
               + ". 커널 덤프(kernel_dump)와 심볼 파일(isf) 경로가 있는지 확인해 주세요."),
    (r"rrudrok returned invalid JSON",
     lambda c: "rrudrok 출력이 JSON 형식이 아니라 읽지 못했습니다. 서버의 rrudrok 버전을 확인해 주세요."),
    (r"Local MCP|MCP tool execution failed|MCP server returned no JSON|local MCP server",
     lambda c: "내부 도구 서버(MCP)와 통신하지 못했습니다. rr-agent를 다시 시작해 주세요."),
    (r"reportlab",
     lambda c: "PDF를 만들 라이브러리(reportlab)가 없습니다. HTML 보고서로 요청하거나 reportlab을 설치해 주세요."),
    (r"Unexpected router fields|Invalid routing choice|Action is outside selected route|CodeAct is only valid|Invalid confidence|Invalid target|Invalid clarification|Invalid scope|Invalid refs|Invalid mentions|Invalid understanding",
     lambda c: "질문을 어느 칸으로 보낼지 정하지 못했습니다. 무엇을 할지 조금 더 구체적으로 말씀해 주세요."),
)


# Words that claim something about every item; wrong when only a page was seen.
_UNIVERSAL = re.compile(r"모든|모두|전부|빠짐없이|하나도|전혀|\ball\b|\bevery\b|\bnone\b", re.I)


def _without_paging(value):
    """Drop the request's limit/offset: a page size is not an observation
    (limit=30 passed the old checker as '30 pods')."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key == "selector" and isinstance(item, dict):
                item = {k: v for k, v in item.items() if k not in ("limit", "offset")}
            elif key in ("limit", "offset"):
                continue
            out[key] = _without_paging(item)
        return out
    if isinstance(value, list):
        return [_without_paging(item) for item in value]
    return value


def _source(row):
    """A stored evidence row as the checker and the model see it: digest and shown rows."""
    if isinstance(row, dict) and isinstance(row.get("digest"), dict):
        return {"digest": row["digest"], "data": row.get("data")}
    return row.get("data") if isinstance(row, dict) else row


_CHECK_ROLES = {
    "tcp_socket": ("sockets", "tcp"),
    "tcp_conntrack": ("conntrack", "tcp"),
    "http_request": ("sessions", "http"),
    "send_activity": ("activities", "send"),
    "file_trace": ("files", None),
    "file_read": ("activities", "read"),
    "file_write": ("activities", "write"),
}
_CHECK_EVIDENCE_ID = re.compile(r"E-[a-f0-9]{16}")


def _check_finding(check, envelopes):
    role, run_id, view = check.get("role"), check.get("run_id"), check.get("view")
    selector = check.get("selector")
    if not all(isinstance(value, str) and value for value in (role, run_id, view)) or not isinstance(selector, dict):
        return None
    if role != "view":
        spec = _CHECK_ROLES.get(role)
        if not spec or view != spec[0] or spec[1] and selector.get("kind") != spec[1]:
            return None

    finding = {"role": role, "run_id": run_id, "view": view}
    status = check.get("status")
    if status == "scope_unverified":
        return {**finding, "state": "unverified"}
    if status not in ("ok", "limited"):
        reason = status if status in ("scope_unresolved", "scope_mismatch", "not_run") else "failed"
        return {**finding, "state": reason}

    evidence_id = check.get("evidence_id")
    envelope = envelopes.get(evidence_id) if isinstance(evidence_id, str) and _CHECK_EVIDENCE_ID.fullmatch(evidence_id) else None
    if envelope is None:
        return {**finding, "state": "unverified"}
    effective = envelope.get("selector")
    scope = envelope.get("scope") or {}
    if (envelope.get("run_id") != run_id or envelope.get("view") != view or not isinstance(effective, dict)
            or semantic_selector(effective) != semantic_selector(selector)
            or not isinstance(scope, dict) or scope.get("unscoped_pod")
            or scope.get("whole_run") and selector.get("pod")):
        return {**finding, "state": "scope_mismatch"}

    digest = envelope.get("digest")
    total = digest.get("total") if isinstance(digest, dict) else None
    count = check.get("count")
    rows = envelope.get("data")
    if (type(total) is not int or total < 0 or type(count) is not int or count < 0 or count != total
            or isinstance(rows, list) and len(rows) > total):
        state = "incomplete" if check.get("complete") is not True or status == "limited" else "unverified"
        return {**finding, "state": state, "evidence_id": evidence_id}
    partial = digest.get("partial")
    exact = (status == "ok" and check.get("complete") is True
             and (partial is None or partial is False or digest.get("known_total") is True))
    if exact:
        return {**finding, "state": "observed" if count else "empty", "count": count, "evidence_id": evidence_id}
    if count > 0:
        return {**finding, "state": "lower_bound", "count": count, "evidence_id": evidence_id}
    return {**finding, "state": "incomplete", "evidence_id": evidence_id}


class AnswerNode:
    """Compose the analyst-facing sentence for any result shape."""

    def __init__(self, agent):
        self.agent = agent

    def assess(self, result: dict) -> dict:
        """Check execution against the grounded question before rendering or remembering it."""
        result = self._assess_requirements(result)
        checks = result.get("answer_checks")
        if (not isinstance(checks, list) or not checks or result.get("status") not in ("ok", "limited")
                or result.get("answer_mode") in ("verified_facts", "source_excerpts")):
            return result
        evidence = result.get("evidence")
        envelopes = evidence if isinstance(evidence, list) else [evidence]
        by_id = {}
        for envelope in envelopes:
            if isinstance(envelope, dict) and isinstance(envelope.get("id"), str):
                evidence_id = envelope["id"]
                # The same id may be reused for identical responses. A conflicting
                # duplicate cannot establish which envelope the count belongs to.
                by_id[evidence_id] = envelope if by_id.get(evidence_id, envelope) == envelope else None
        findings = []
        rejected = set()
        for check in checks:
            if not isinstance(check, dict) or (finding := _check_finding(check, by_id)) is None:
                continue
            findings.append(finding)
            evidence_id = check.get("evidence_id")
            if isinstance(evidence_id, str) and (
                finding["state"] == "scope_mismatch" or evidence_id in by_id and by_id[evidence_id] is None
            ):
                rejected.add(evidence_id)
        if not findings:
            return result
        rejected.difference_update(finding.get("evidence_id") for finding in findings)
        if rejected:
            retained = [env for env in envelopes if isinstance(env, dict) and env.get("id") not in rejected]
            if not retained and all(finding["state"] == "scope_mismatch" for finding in findings):
                return {**result, "evidence": [], "status": "unverified", "answer_state": "mismatch",
                        "message": "요청한 조회 범위와 일치하는 근거를 확인하지 못했습니다."}
            result = {**result, "evidence": retained}
        if any(finding["state"] not in ("observed", "empty") for finding in findings):
            result = {**result, "status": "limited", "answer_state": "partial"}
        return {**result, "answer_findings": findings}

    def _assess_requirements(self, result: dict) -> dict:
        required = result.get("query_requirements") or []
        if not required or result.get("status") not in ("ok", "limited"):
            return result
        evidence = result.get("evidence")
        envelopes = evidence if isinstance(evidence, list) else [evidence]

        def covers(envelope, requirement):
            if not isinstance(envelope, dict) or envelope.get("view") != requirement["view"]:
                return False
            selector = envelope.get("selector") or {}
            return all(selector.get(key) == value for key, value in requirement["selector"].items())

        missing = [requirement for requirement in required if not any(covers(env, requirement) for env in envelopes)]
        matched = [env for env in envelopes if any(covers(env, requirement) for requirement in required)]
        if not matched:
            return {**result, "evidence": [], "status": "unverified", "answer_state": "mismatch",
                    "message": "요청에 지정한 대상과 조회 조건이 적용된 근거를 확인하지 못했습니다."}
        limited = result.get("status") == "limited" or bool(result.get("failed")) or any(
            (env.get("scope") or {}).get("unscoped_pod")
            or (env.get("digest") or {}).get("partial") and not (env.get("digest") or {}).get("known_total")
            for env in matched)
        if missing or limited:
            remaining = ", ".join(dict.fromkeys(safe_text(item["view"]) for item in missing))
            note = (f"요청 조건을 확인하지 못한 조회는 {remaining}입니다." if remaining else
                    "조회에 제한이 있어 확인한 항목과 범위만 표시합니다.")
            notes = list(result.get("notes") or [])
            assessed = {**result, "evidence": matched, "answer_state": "partial"}
            if result.get("status") == "limited" and assessed.get("message"):
                notes.append(str(assessed.pop("message")))
            return {**assessed, "notes": [note, *notes]}
        return {**result, "answer_state": "complete"}

    # ---- entry point -------------------------------------------------
    def compose(self, question: str, result: dict) -> tuple[str, str]:
        """Return (text, source) for command, template, or grounded model results."""
        status = result.get("status")
        if status == "approval_required" and isinstance(result.get("approval"), dict):
            ttl = getattr(getattr(getattr(self.agent.service, "config", None), "limits", None), "approval_ttl_s", None)
            return approval_prompt(result["approval"], ttl_s=ttl), "fixed"
        if status == "error":
            return self._error(result), "fixed"
        if status == "ok" and result.get("answer_mode") in ("verified_facts", "source_excerpts"):
            # CodeAct: the app already read the values from the sources and wrote
            # them with their evidence IDs. No model rephrases them: on 12-01
            # (EC2, v10 run) the rephrasing took 207 s and read the dump count
            # as a tamper sign.
            return str(result.get("message", "")), "fixed"
        conclusion = result.get("grounded_conclusion")
        prefix = f"{conclusion}\n\n" if status in ("ok", "limited") and isinstance(conclusion, str) and conclusion else ""
        if not prefix and (answer := first_line(question, getattr(self.agent, "query_plan", None), result)):
            prefix = answer + "\n\n"
        if result.get("answer_findings"):
            matched = (getattr(self.agent, "targets", None) or {}).get("matched") or []
            notes = ["이름 확인: " + ", ".join(matched)] if matched else []
            adjusted = [str(item) for item in result.get("adjusted") or [] if isinstance(item, str)]
            if adjusted:
                notes.append("※ " + " · ".join(adjusted[:3]))
            return prefix + render_result(result, detail_notes=notes), "grounded" if prefix else "fixed"
        if result.get("message"):
            # Guidance a cell already wrote (clarification, need a run, nothing
            # to look up, CodeAct limits). Keep it verbatim.
            return prefix + str(result["message"]), "grounded" if prefix else "cell"
        rendered = render_result(result)
        if rendered is not None:
            adjusted = [str(a) for a in result.get("adjusted") or [] if isinstance(a, str)]
            if adjusted:
                # First line: the analyst sees at once that the condition was changed.
                rendered = "※ " + " · ".join(adjusted[:3]) + "\n" + rendered
            return prefix + rendered, "grounded" if prefix else "fixed"
        return "결과를 받았지만 이 형식의 요약을 표시하지 못했습니다. --json으로 상세 결과를 확인해 주세요.", "fixed"

    @staticmethod
    def _truncated(result):
        """The model saw only part of a result: cut bytes, or a page of a longer list."""
        evidence = result.get("evidence")
        envelopes = evidence if isinstance(evidence, list) else [evidence]
        sources = result.get("sources") if isinstance(result.get("sources"), dict) else {}
        envelopes = [*envelopes, *sources.values()]
        for env in envelopes:
            if not isinstance(env, dict):
                continue
            if env.get("truncated") is True:
                return True
            table = env.get("digest") if isinstance(env.get("digest"), dict) else {}
            if type(table.get("total")) is int and type(table.get("shown")) is int and table["total"] > table["shown"]:
                return True
        return any(isinstance(row, dict) and row.get("truncated") is True for row in result.get("rows", []) or [])

    def check(self, text, data, ids, question=""):
        """Reject model prose whose ids, names, numbers or claims are not in the result."""
        if not text or len(text) > 1500 or "<|" in text or "```" in text:
            return False
        cited = set(_REFERENCE.findall(text))
        known = set(ids) | {item.get("id") for item in self.agent.state.get("evidence", [])}
        if ids and not cited:
            return False
        if not cited <= known:
            return False
        blob = json.dumps(data, ensure_ascii=False)
        lower = blob.lower()
        if self._truncated(data if isinstance(data, dict) else {}) and _UNIVERSAL.search(text):
            return False  # "모두 dead" from a page of a longer list (11-29 EC2)
        data = _without_paging(data)
        numbers = self._numbers(data)
        asked = question.lower()
        for word, aliases in _CLAIMS.items():
            if word in text.lower() and word not in lower and not any(alias in lower for alias in aliases):
                return False
        for token in _FACT.findall(_REFERENCE.sub(" ", text)):
            if token.upper() in _GENERIC or token.lower() in asked:
                continue
            if re.fullmatch(r"\d+(?:\.\d+)?", token):
                if token not in numbers:
                    return False
                continue
            if not re.search(r"(?<![A-Za-z0-9])" + re.escape(token.lower()) + r"(?![A-Za-z0-9])", lower):
                return False
        return True

    @staticmethod
    def _numbers(data):
        found = set()

        def walk(node):
            if isinstance(node, dict):
                for value in node.values():
                    walk(value)
            elif isinstance(node, list):
                found.add(str(len(node)))
                for value in node:
                    walk(value)
            elif type(node) in (int, float) and math.isfinite(node):
                found.add(str(node))
                if float(node).is_integer():
                    found.add(str(int(node)))
            elif isinstance(node, str):
                found.update(re.findall(r"\d+(?:\.\d+)?", node))
        walk(data)
        return found

    # ---- errors ------------------------------------------------------------
    def _error(self, result):
        raw = safe_text(str(result.get("error") or result.get("message") or ""))
        state = self.agent.state
        ctx = {"route": state.get("route"), "case": state.get("case_id"), "run": state.get("run_id"),
               "raw": raw}
        code = result.get("error_code")
        if code:
            return _MODEL_ERRORS.get(code, "모델 요청에 실패했습니다. 잠시 뒤 다시 시도해 주세요.")
        message = None
        for pattern, build in _RULES:
            if re.search(pattern, raw, re.I):
                message = build(ctx)
                break
        if message is None:
            message = "요청을 처리하지 못했습니다." + (f" 원인: {raw[:160]}" if raw else "")
        if ctx["route"] == "query":
            message += " " + _QUERY_FAILED_NOTE
        return message
