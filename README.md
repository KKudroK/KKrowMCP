<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/kkrowmcp-logo-dark.png">
    <img src="docs/images/kkrowmcp-logo.png" alt="KKrowMCP" width="460">
  </picture>
</p>

<p align="center">
  <b>KKrow 분석 결과를 한국어로 묻고, 근거 번호가 붙은 답을 받는 대화형 조사 셸</b><br>
  LangGraph 에이전트 <code>kk-agent</code> · FastMCP 서버 <code>kk-agent-mcp</code> · 로컬 Ollama
</p>

<p align="center">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white">
  <img alt="LangGraph" src="https://img.shields.io/badge/LangGraph-agent-1C3C3C?style=flat-square">
  <img alt="FastMCP stdio" src="https://img.shields.io/badge/MCP-FastMCP%20%C2%B7%20stdio-0044CC?style=flat-square">
  <img alt="Ollama gpt-oss:120b" src="https://img.shields.io/badge/Ollama-gpt--oss%3A120b%20%C2%B7%20medium%20%C2%B7%2016k-000000?style=flat-square&logo=ollama&logoColor=white">
</p>

<p align="center">
  <a href="#-아키텍처">아키텍처</a>
  ·
  <a href="#-실제-화면">실제 화면</a>
  ·
  <a href="#-빠른-시작">빠른 시작</a>
  ·
  <a href="kk-agent/README.md">상세 문서</a>
  ·
  <a href="https://github.com/KKudroK/KKrow">KKrow</a>
</p>

<p align="center">
  <img src="docs/images/screen-welcome.png" alt="kk-agent 전체 화면 TUI와 슬래시 명령 메뉴" width="100%">
</p>

---

## ✨ 하는 일

- **묻기만 하면 조회** — 라우터가 질문을 조회 계획으로 바꾸고, `kkrow show --json`을 읽기 전용으로 부릅니다.
- **답마다 근거 번호** — 모든 답에 조회 번호(`E-…`)가 붙고, 결과에서 확인되지 않은 값은 `※`로 따로 밝힙니다.
- **바꾸는 일은 승인 뒤에만** — 분석 시작·보고서 생성은 분석가의 `y/N` 승인을 받은 뒤 실행합니다.
- **외부 조회 없음** — VirusTotal은 KKrow IoC 워커만 부르고, kk-agent는 `analysis.db`에 저장된 평판만 읽습니다.
- **로컬 모델** — Ollama `gpt-oss:120b`(추론 medium, 맥락 16k). 질문과 결과가 외부 LLM API로 나가지 않습니다.

## 🧭 아키텍처

<p align="center">
  <img src="docs/images/architecture.png" alt="kk-agent 아키텍처: Ollama, InvestigationAgent, MCPClientService, FastMCP, Service, KKrow CLI·분석 워커·ReportBuilder·audit.db" width="100%">
</p>

질문 하나가 지나가는 길:

<p align="center">
  <img src="docs/images/mcp-logic.png" alt="MCP 로직: 입력 → LangGraph 앱(라우터·검사 및 매칭·도구 호출·승인 노드·답변 노드) → MCP 서버(kk-agent-mcp) → 실행 대상(KKrow, analysis.db, audit.db)" width="100%">
</p>

1. **입력** — 분석가가 자연어 질문, `/명령`, 승인 `y/N`을 입력합니다.
2. **LangGraph 앱** — 라우터(LLM) → 검사·매칭(코드) → 도구 호출 → 승인 노드 → 답변 노드(LLM). 최근 4턴과 맥락 메모를 함께 봅니다.
3. **MCP 서버** — stdio FastMCP `kk-agent-mcp`의 도구(서버 관리·분석 실행·결과 조회·IOC·보고서·승인)가 Service를 거쳐 kkrow를 부릅니다.
4. **실행 대상** — `kkrow show --json`으로 `analysis.db`를 읽고, 도구 호출 기록과 보고서는 `audit.db`에 남깁니다.

## 📸 실제 화면

저장된 VirusTotal 평판을 외부 재조회 없이 읽어, 근거 번호와 함께 답합니다.

<p align="center">
  <img src="docs/images/screen-ioc.png" alt="45.9.148.108 지표와 VirusTotal 평판 질의 결과" width="100%">
</p>

메타데이터 서버(`169.254.169.254`) 접속을 물으면 `TIME_WAIT` 소켓의 파드 귀속 근거와 남아 있는 `send` 행위를 함께 보여 줍니다.

<p align="center">
  <img src="docs/images/screen-imds.png" alt="169.254.169.254에 접속한 파드와 활동 질의 결과" width="100%">
</p>

<sub>화면은 RS01 시나리오 덤프(`rs01_s3`)를 `gpt-oss:20b`로 질의한 기록입니다.</sub>

## 🚀 빠른 시작

준비물: Python 3.11 이상 · Schema v13을 읽는 [`kkrow`](https://github.com/KKudroK/KKrow) · Ollama · (CodeAct를 쓸 때) Docker

```bash
cd kk-agent
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -e .
ollama pull gpt-oss:120b
docker build -t rr-codeact-runner:1 sandbox   # CodeAct를 쓸 때만
kk-agent --config ./config.toml
```

- KKrow를 설치했다면 `kkrow mcp`가 같은 셸을 엽니다. (`kkrow mcp --run rs01_s3`)
- 모델 없이 화면과 명령 흐름만 보려면 `kk-agent --config ./config.toml --offline`
- 덤프·run 등록, 명령어, 승인 규칙은 [상세 문서](kk-agent/README.md)에 있습니다.

## 🔧 모델 설정

```toml
# kk-agent/config.toml
[model]
name = "gpt-oss:120b"   # 약 65 GB (MXFP4)
reasoning = "medium"    # 답 전에 먼저 생각: off | low | medium | high
num_ctx = 16384         # 지시문 + 최근 4턴 + 결과 행 + 생각
```

- g6e.2xlarge(L40S 48 GB · RAM 64 GiB)에서는 GPU에 다 들어가지 않는 층을 RAM에 둡니다. `deploy/setup_ec2.sh` 기본값(Ollama 메모리 48G · CPU 6 · 디스크 80 GiB · 맥락 16384)이 이 구성에 맞춰져 있습니다.
- 가볍게 시험할 때는 `name = "gpt-oss:20b"`로 바꿉니다.

## 📁 구성

```text
KKrowMCP/
├── kk-agent/
│   ├── agent/         # LangGraph: 라우터 · 검사·매칭 · 승인 · 답변 · TUI
│   ├── mcp_server/    # FastMCP 서버(kk-agent-mcp) · Service · kkrow CLI 연결
│   ├── sandbox/       # CodeAct Docker 실행기
│   ├── deploy/        # EC2 설치·점검
│   ├── scripts/       # 시나리오 질문 묶음 · 평가
│   ├── tests/
│   ├── config.toml
│   ├── README.md      # 설치·설정·사용 상세
│   └── VALIDATION.md  # 검증 기록
├── docs/images/
└── README.md
```

## 🔗 KKrow와의 관계

- 코드는 KKrow `main`의 `mcp/kk-agent`(`6fa236c`)와 같습니다. 다른 곳은 모델 설정(`config.toml`, `deploy/setup_ec2.sh`), 상세 문서의 모델 안내와 링크, KKrow의 Rust 자산이 없으면 건너뛰는 TUI 마스코트 테스트 하나입니다.
- `analysis.db`는 KKrow가 만들고, kk-agent는 읽기만 합니다.
- 원본 덤프 · 분석 DB · 비밀 키 · 로컬 설정은 이 저장소에 넣지 않습니다.
