# 설계 뼈대와 현재 구현

첨부된 뼈대의 역할은 따랐지만, 파일 구조와 설정 키가 1:1로 같지는 않다. 이 저장소는 현재 구현을 `rr-agent/` 아래에 보존한다.

![기준 폴더 뼈대](screenshots/expected-folder-layout.png)

```text
rr-agent/
├── cli.py
├── config.toml
├── pyproject.toml
├── agent/
│   ├── state.py  graph.py  router.py  approve.py
│   └── cells/
│       ├── server.py  analyze.py  query_fixed.py
│       └── query_codeact.py  ioc.py  report.py
├── mcp_server/
│   ├── server.py  client.py  service.py
│   ├── rrudrok_cli.py  worker.py  config.py
│   ├── shaping.py  audit.py  ioc.py  report.py
│   └── templates/report.html.j2
├── sandbox/
│   ├── Dockerfile  runner.py  host.py
├── deploy/
├── scripts/
└── tests/
```

| 설계상의 위치·역할 | 현재 구현 | 차이의 의미 |
| --- | --- | --- |
| `cli.py`, `agent/`와 여섯 cell 파일 | 같은 경로 | 입력·라우팅·승인·고정 조회와 CodeAct 경로를 유지했다. 다섯 route 중 query에 두 cell이 있다. |
| `mcp_server/tools/analysis.py`, `server_admin.py` | [service.py](../rr-agent/mcp_server/service.py#L1) | 별도 `tools/` 패키지 대신 공통 서비스에 도구 구현을 모았다. |
| `mcp_server/tools/ioc.py`, `report.py` | [ioc.py](../rr-agent/mcp_server/ioc.py#L1), [report.py](../rr-agent/mcp_server/report.py#L1) | IOC·보고서 처리는 서비스가 호출하는 모듈로 분리했다. |
| MCP 도구 등록과 실행 | [server.py](../rr-agent/mcp_server/server.py#L25), [client.py](../rr-agent/mcp_server/client.py#L62) | stdio 서버와 이를 계속 유지하는 앱 클라이언트를 분리했다. |
| `sandbox/Dockerfile`, `runner.py` | 같은 경로와 [host.py](../rr-agent/sandbox/host.py#L52) | 호스트 쪽 Docker 생성·제한·도구 중계·종료를 `host.py`에 추가했다. 베이스 이미지는 현재 `python:3.11-slim`이다. |
| `templates/report.html.j2` | [mcp_server/templates/report.html.j2](../rr-agent/mcp_server/templates/report.html.j2) | wheel 설치에도 템플릿이 포함되도록 [setuptools package data](../rr-agent/pyproject.toml#L26)로 배치했다. |
| 배포·검증 보조 파일 | `deploy/`, `scripts/`, `tests/` | EC2 설치·수집·빌드·실측 검사와 자동 테스트를 추가했다. 원본 덤프나 실행 환경 자체는 소스가 아니다. |

## 설정 키 대응

설계 예시의 TOML을 그대로 사용하기보다 현재 [config.toml](../rr-agent/config.toml#L1)을 기준으로 설정해야 한다.

| 설계 예시 | 현재 설정·동작 |
| --- | --- |
| `[model] name`, `temperature`, `num_ctx` | 같은 키를 사용한다. `host`, `timeout_s`, `confidence_threshold`를 추가했다. |
| `[model] think = false` | 설정 키로 읽어 적용하지 않고 [모델 요청에서 `think: false`를 고정](../rr-agent/agent/router.py#L75)한다. |
| `[paths] dumps`, `runs`, `reports`, `rrudrok` | 같은 키를 사용하며 감사·작업 상태용 `state`를 추가했다. 상대 경로는 설정 파일 위치를 기준으로 해석한다. |
| `[limits] show_rows = 30` | 고정 조회는 [기본 30행](../rr-agent/agent/cells/query_fixed.py#L9)을 요청하고, `[limits] max_rows = 100`은 허용 상한이다. 같은 의미의 키는 아니다. |
| `[limits] codeact_steps = 8` | `[sandbox] max_iterations = 8` |
| `[limits] codeact_tool_calls = 30` | `[sandbox] max_calls = 30` |
| `[limits] sandbox_timeout_s = 60` | `[sandbox] timeout_s = 60` |
| 출력·승인·분석 제한 | `[sandbox] output_bytes`와 `[limits]`의 조회·분석·승인·결과 크기 제한을 별도로 둔다. |

폴더가 대응한다는 사실과 대화 품질이 완성됐다는 평가는 별개다. 현재 남은 출력·모델 문제는 [KNOWN_ISSUES.md](KNOWN_ISSUES.md)에 기록했다.
