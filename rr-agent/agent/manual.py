"""Analyzer manual: what each route and each rrudrok screen does.

One source for every prompt that has to choose a tool. The router and the
result-analysis tool choice share one fixed prompt prefix with both manuals
(route manual, view manual) and both rule sets, so the model server reads it
once and reuses it; the per-turn memo comes after it. CodeAct reads the view
manual too.

Views follow rrudrok's own `show` reference (docs/cli_design_and_reference.md
and docs/recovery_and_views.md in KKudroK/rrudrok). Only selectors that
rr-agent passes to rrudrok are described (mcp_server/rrudrok_cli.py).
To teach the model something new, edit this file, not the examples.
"""
from __future__ import annotations

# The 15 rrudrok `show` screens, in rrudrok's own three stages.
# attack needs rrudrok 1.0.1+ (schema v10): an older binary says so (service.py).
VIEWS = ("summary", "nodes", "pods", "diff", "pod",
         "secrets", "control-sockets", "share-host",
         "between", "chains", "requests", "sessions", "drift", "timeline", "attack")

# Optional selectors and the screens that accept them (rrudrok_cli.py).
KINDS = {
    "drift": ("memfd_fileless", "identity_mismatch", "host_socket_mount", "modified_exec_vma",
              "unlinked_artifact", "writable_container_artifact", "temporary_archive",
              # rrudrok 1.0.1 (12-01 pull): host files found in memory
              "host_persistence_config", "host_build_artifact", "oci_image_document"),
    "secrets": ("k8s_sa_jwt", "env_secret", "runtime_credential"),
    "timeline": ("sandbox", "process", "shim_exec", "exited", "printk", "capture", "residual"),
    "share-host": ("sharing", "access"),
}
# Words that name each kind in a question (lower case). A kind the question
# does not name is dropped by code (cells/query.py): "변조 흔적 전체" after a
# memfd question kept kind=memfd_fileless, "타임라인 보여 줘" got
# kind=sandbox (1 of 86 events) (12-01 RS04).
KIND_WORDS = {
    "memfd_fileless": ("memfd", "fileless", "파일리스", "파일 없이", "메모리에서만"),
    "identity_mismatch": ("identity", "masquerad", "위장", "정체", "이름을 바꾼", "이름 바꾼", "이름을 바꿔",
                          "이름이 다른", "이름 불일치", "경로 불일치", "가장한"),
    "host_socket_mount": ("host_socket", "호스트 소켓", "소켓 마운트"),
    "modified_exec_vma": ("exec_vma", "vma", "실행 메모리"),
    "unlinked_artifact": ("unlinked", "삭제", "지워진", "지운", "지웠"),
    "writable_container_artifact": ("writable", "쓰기 가능"),
    "temporary_archive": ("archive", "압축"),
    "host_persistence_config": ("persistence", "지속성", "자동 실행 설정", "cron", "systemd"),
    "host_build_artifact": ("build_artifact", "빌드 산출물", "이미지 빌드"),
    "oci_image_document": ("oci", "이미지 문서", "image manifest"),
    "k8s_sa_jwt": ("jwt", "serviceaccount", "서비스어카운트", "sa 토큰"),
    "env_secret": ("env_secret", "환경변수", "환경 변수"),
    "runtime_credential": ("runtime_credential", "credential", "런타임 자격"),
    "sandbox": ("sandbox", "샌드박스"),
    "process": ("프로세스 이벤트", "process 이벤트"),
    "shim_exec": ("shim",),
    "exited": ("exited", "종료된 프로세스", "종료 이벤트"),
    "printk": ("printk", "커널 로그", "dmesg"),
    "capture": ("수집 시각", "capture"),
    "residual": ("residual", "잔존"),
    "sharing": ("sharing", "네임스페이스 공유", "자격 공유"),
    "access": ("access", "호스트 경로 접근", "fd 접근"),
}
# Screen titles the analyst reads (screens.TITLES) and words for them. When a
# question names exactly one of these screens and the model chose another,
# code adds the named one: "연결 근거 보여 줘" went to between (0 rows)
# instead of chains (12 rows) (12-01 RS04).
VIEW_WORDS = {"chains": ("연결 근거", "체인"), "timeline": ("타임라인", "시간순"),
              "drift": ("변조 흔적",), "sessions": ("세션",), "secrets": ("비밀정보",),
              "pods": ("파드 목록",), "summary": ("전체 요약",), "between": ("통신 관계",),
              "requests": ("go http 요청", "http 요청"), "diff": ("레플리카 비교",),
              "attack": ("att&ck", "attack", "mitre", "공격 기법", "기법")}
QUERY_VIEWS = ("secrets", "drift")
# Words that ask for the whole run. A pod picked in an earlier question then
# does not narrow this one (it stays picked): "전체 요약 보여 줘" after an
# api-gateway question showed api-gateway's sessions only (12-01 RS01).
WHOLE_RUN_WORDS = ("전체", "모든 파드", "파드 전부", "클러스터", "whole run", "all pods")
# Things rrudrok keeps under another name: (view, search word, why, words in a
# question). Code adds this search next to the question's own words, so both
# screens are shown. An LD_PRELOAD rootkit writes /etc/ld.so.preload, but
# rrudrok keeps the library that file loads, not the file: "ld.so.preload 흔적"
# found 0 rows while /usr/local/lib/libprocesshider.so (writable_container_artifact,
# held by the masquerading bioset) was there, the only .so of 547 rows (12-01 RS01).
RELATED_QUERIES = (
    ("drift", ".so", "LD_PRELOAD로 올라가는 공유 라이브러리",
     ("ld.so.preload", "ld_preload", "ld preload", "preload", "프리로드", "공유 라이브러리", "라이브러리 주입",
      "shared object", "shared librar")),
)
# What a result question needs, decided by the model: show = the chosen screens
# as they are answer it; investigate = follow or combine evidence (CodeAct).
# English on purpose: the Korean prompt says 분석 everywhere (분석 실행, 분석
# 결과, 분석기 설명서), and a choice named 분석 drew every answer to it.
NEEDS = ("show", "investigate")
MAX_SCREENS = 3
POD_SECTIONS = ("boundary", "tree", "tty", "net", "chains", "secrets", "api", "sessions", "drift",
                "control", "share-host", "host-access", "gaps")

ROUTE_MANUAL = """[칸 설명서]
server (서버 관리) — 덤프 안의 내용은 보지 않는다.
- list_dumps: 분석할 수 있게 등록된 덤프(case) 이름 목록. 예: 덤프 뭐 있어, 분석할 수 있는 거.
- list_runs: 이미 돌린 분석 결과(run) 여러 건의 목록(끝난 것·진행 중인 것 모두). 예: 분석 목록, 결과 목록, run 뭐 있어, 어떤 분석을 돌렸는지. 질문에 '목록'이 있으면 get_status가 아니다.
- server_status: 서버 디스크·메모리와 진행 중인 분석 작업 수.
- get_audit: 이 run에서 부른 도구 기록.
- cleanup: 에이전트 로그나 보고서 정리. 먼저 지울 후보 목록을 보여 주고(승인 불필요), 실제로 지울 때만 승인. 덤프와 분석 결과는 지우지 않는다.
analyze (분석 실행) — 새 분석을 시작하거나 run 한 건의 진행을 본다. 끝난 결과의 내용은 읽지 않는다(그건 query).
- start_analysis: 덤프를 새로 분석한다. 입력 검사 후 승인을 받고 시작하며 수 분 걸린다.
- check_case: 분석 전에 입력 파일만 검사한다.
- get_status: 선택된 run 한 건이 어디까지 됐는지 본다(진행 중·끝남·실패, 로그 끝부분). 예: 분석 끝났어?, 아직 돌아가? 목록이 아니고 결과 내용도 보지 않는다.
query (결과 조회) — 끝난 run에서 파드·통신·세션·변조·비밀정보·타임라인·요약 등 덤프 안의 내용을 읽는다. 어떤 화면을 볼지는 [도구 고르기]에서 다시 고르므로 action은 null.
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
- between: 클러스터 전체의 노드 간·파드 간 확인된 통신 관계(Service VIP, 5-튜플, TIME_WAIT, TCP 순서 번호 검증)와 연결 없음 요약. 파드 하나가 누구와 통신했는지는 pod 화면 section=net.
- chains: 런타임 핸들 → 커널 FD → 소켓/CRI → 상대 파드로 이어지는 연결 근거, kubectl exec 자손 계보.
- requests: Go HTTP/1·HTTP/2·gRPC 요청 객체와 그 고루틴·소켓·상대 파드. Go 런타임만.
- sessions: 평문 HTTP, 복호화된 TLS·AEAD 세션, CRI gRPC 조각. 메모리 원문 일부가 들어 있다.
- drift: 컨테이너 시작 뒤 생긴 변조 흔적. kind: memfd_fileless(파일 없이 메모리에서 실행), identity_mismatch(실행 이름·경로 불일치), host_socket_mount(호스트 소켓·타 파드 경로 마운트), modified_exec_vma(파일 없는 실행 메모리), unlinked_artifact(삭제됐지만 남은 파일), writable_container_artifact, temporary_archive, host_persistence_config(호스트 자동 실행 설정), host_build_artifact, oci_image_document. query로 검색어.
- timeline: 시간순 이벤트. 부팅 기준·수집 시각·시각 미상을 나눈다. kind: sandbox, process, shim_exec, exited, printk, capture, residual.
- attack: 분석기가 근거로 판정한 MITRE ATT&CK 기법(기법 번호·판정·파드·근거). 공격 기법, ATT&CK, 어떤 공격인지 물을 때.
조건: kind는 drift·secrets·timeline·share-host에만, query는 secrets·drift에만, section은 pod에만 쓴다. 파드를 가리킨 질문에는 선택된 파드가 자동으로 붙는다.
주의: 화면에 없다고 실제로 없었다는 뜻이 아니다(수집 범위·잘림). 관측은 실행·성공·인과를 입증하지 않는다."""


PICK_RULES = """[도구 고르기 규칙] [도구 고르기] 요청이 오면 바로 위 query 질문에 쓸 화면을 먼저 고르고, 그다음 처리 방식을 고른다.
- screens: 답에 필요한 화면을 화면 설명서에서 1~3개 고른다. 질문에 나온 대상마다 그 대상을 보여 주는 화면을 넣는다.
- 질문이 직전 화면의 #번호를 가리키면 그 항목이 나온 화면을 넣는다. 파드를 가리키면 pod 화면이다.
- kind·query는 질문에 그 종류나 검색어가 나올 때만 적는다(예: memfd 흔적 있어? → drift kind=memfd_fileless). 종류를 말하지 않은 질문에는 쓰지 않는다.
- pod 화면은 질문이 묻는 부분의 section을 적는다(통신=net, 프로세스=tree, 변조=drift, 세션=sessions, 비밀정보=secrets). 파드 전체 개요만 물으면 section 없이.
- need는 show 또는 investigate.
  show: 고른 화면의 내용을 그대로 보여 주면 답이 되는 질문. 있는지·몇 개인지·목록·상세도 show. 화면이 여러 개여도, diff·between처럼 비교를 보여 주는 화면이어도 show.
  investigate: 화면 2개 이상이 필요하고, 한 화면에서 찾은 대상을 다른 화면에서 다시 찾아 이어 보거나 여러 화면의 값을 맞춰 이유나 순위를 판단해야 답이 되는 질문. 화면이 1개면 show다."""
