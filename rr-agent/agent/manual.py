"""Analyzer manual: what each route and each rrudrok screen does.

One source for every prompt that has to choose a tool: the router reads the
route manual, the result-query picker and CodeAct read the view manual.
They sit in the fixed part of each prompt (identical every call, so the
model server can reuse it); the per-turn memo comes after them.

Views follow rrudrok's own `show` reference (docs/cli_design_and_reference.md
and docs/recovery_and_views.md in KKudroK/rrudrok). Only selectors that
rr-agent passes to rrudrok are described (mcp_server/rrudrok_cli.py).
To teach the model something new, edit this file, not the examples.
"""
from __future__ import annotations

# The 14 rrudrok `show` screens, in rrudrok's own three stages.
VIEWS = ("summary", "nodes", "pods", "diff", "pod",
         "secrets", "control-sockets", "share-host",
         "between", "chains", "requests", "sessions", "drift", "timeline")

# Optional selectors and the screens that accept them (rrudrok_cli.py).
KINDS = {
    "drift": ("memfd_fileless", "identity_mismatch", "host_socket_mount", "modified_exec_vma",
              "unlinked_artifact", "writable_container_artifact", "temporary_archive"),
    "secrets": ("k8s_sa_jwt", "env_secret", "runtime_credential"),
    "timeline": ("sandbox", "process", "shim_exec", "exited", "printk", "capture", "residual"),
    "share-host": ("sharing", "access"),
}
QUERY_VIEWS = ("secrets", "drift")
POD_SECTIONS = ("boundary", "tree", "tty", "net", "chains", "secrets", "api", "sessions", "drift",
                "control", "share-host", "host-access", "gaps")

ROUTE_MANUAL = """[칸 설명서]
server (서버 관리) — 덤프 안의 내용은 보지 않는다.
- list_dumps: 분석할 수 있게 등록된 덤프(case) 이름 목록. 예: 덤프 뭐 있어, 분석할 수 있는 거.
- list_runs: 이미 돌린 분석 결과(run) 목록과 상태(완료·진행 중·실패). 예: 분석 목록, 결과 목록, 어떤 분석을 돌렸는지.
- server_status: 서버 디스크·메모리와 진행 중인 분석 작업 수.
- get_audit: 이 run에서 부른 도구 기록.
- cleanup: 에이전트 로그나 보고서 정리. 덤프와 분석 결과는 지우지 않는다. 승인 필요.
analyze (분석 실행) — 끝난 결과를 읽지 않는다(그건 query).
- start_analysis: 덤프를 새로 분석한다. 입력 검사 후 승인을 받고 시작하며 수 분 걸린다.
- check_case: 분석 전에 입력 파일만 검사한다.
- get_status: 돌아가는 분석이 끝났는지 본다.
query (결과 조회) — 끝난 분석 결과에서 파드·통신·세션·변조·비밀정보·타임라인·요약 등 덤프 안의 내용을 읽는다. 어떤 화면을 볼지는 이 칸 안에서 다시 고르므로 action은 null.
ioc (외부 평판) — 결과에서 공개 IP·도메인·해시를 추린다(extract_iocs). 외부 평판 조회를 분명히 요청할 때만 lookup_iocs(승인 필요). 원본 덤프나 파일은 보내지 않는다.
report (보고서) — 보고서 파일을 명시적으로 요청할 때만 build_report(PDF/HTML). 만든 보고서 목록은 list_reports."""

VIEW_MANUAL = """[화면 설명서] rrudrok 분석 결과 화면. 화면 하나가 한 가지 대상을 보여 준다.
1단계 클러스터·파드 현황
- summary: 노드·파드·체인·시크릿·세션·드리프트 건수, 분석 상태(complete/partial), 수집 시간창. 전체 상황이나 개수를 물을 때.
- nodes: 노드별 파드 수, PodDump 수, 노드 간 연결 상태.
- pods: 복원된 파드 목록(이름·네임스페이스·IP·상태 SANDBOX_ALIVE/OOM_KILL_CANDIDATE/SANDBOX_DEAD_RESIDUAL/POLICY_BOUNDARY_ONLY). 종료된 파드도 포함.
- diff: 같은 워크로드의 레플리카끼리 비교. 이상 징후가 가장 적은 파드를 기준으로 자동 비교한다. 정상 레플리카와 뭐가 다른지 물을 때.
- pod: 선택된 파드 하나의 상세. section으로 일부만 본다: boundary(상태·수집 경계), tree(프로세스 계보·exe·cmdline·environ), tty(kubectl exec 화면), net(통신 관계), chains, secrets·api(SA 토큰과 K8s API 요청), sessions, drift, control(CRI 제어 소켓), share-host·host-access(호스트 공유·접근), gaps(미수집·미지원 경계).
2단계 제어 평면·자격증명·격리
- secrets: 복구된 ServiceAccount JWT, 환경변수·힙 비밀정보와 출처 파드, 소유 파드 불일치. kind: k8s_sa_jwt, env_secret, runtime_credential. query로 검색어.
- control-sockets: 컨테이너 런타임 UNIX 제어 소켓 연결, FD 보유자, 복원된 CRI gRPC 요청·응답.
- share-host: 호스트 네임스페이스·자격 공유(kind=sharing)와 호스트 경로·FD 접근 경로(kind=access).
3단계 교차 계층 증거
- between: 노드 간·파드 간 확인된 통신 관계(Service VIP, 5-튜플, TIME_WAIT, TCP 순서 번호 검증)와 연결 없음 요약.
- chains: 런타임 핸들 → 커널 FD → 소켓/CRI → 상대 파드로 이어지는 연결 근거, kubectl exec 자손 계보.
- requests: Go HTTP/1·HTTP/2·gRPC 요청 객체와 그 고루틴·소켓·상대 파드. Go 런타임만.
- sessions: 평문 HTTP, 복호화된 TLS·AEAD 세션, CRI gRPC 조각. 메모리 원문 일부가 들어 있다.
- drift: 컨테이너 시작 뒤 생긴 변조 흔적. kind: memfd_fileless(파일 없이 메모리에서 실행), identity_mismatch(실행 이름·경로 불일치), host_socket_mount(호스트 소켓·타 파드 경로 마운트), modified_exec_vma(파일 없는 실행 메모리), unlinked_artifact(삭제됐지만 남은 파일), writable_container_artifact, temporary_archive. query로 검색어.
- timeline: 시간순 이벤트. 부팅 기준·수집 시각·시각 미상을 나눈다. kind: sandbox, process, shim_exec, exited, printk, capture, residual.
조건: kind는 drift·secrets·timeline·share-host에만, query는 secrets·drift에만, section은 pod에만 쓴다. 파드를 가리킨 질문에는 선택된 파드가 자동으로 붙는다.
주의: 화면에 없다고 실제로 없었다는 뜻이 아니다(수집 범위·잘림). 관측은 실행·성공·인과를 입증하지 않는다."""
