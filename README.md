# KKudrokMCP

rrudrok의 JSON CLI를 MCP 도구와 대화형 CLI로 연결한 `rr-agent` 구현이다. 2026-11-24에 작성한 소스와 실제 EC2 검증 결과, 사용자가 제공한 설계·출력 캡처를 정리했다.

2026-11-25에는 일반 출력의 한국어 표시와 CodeAct의 필드 기반 근거 검증을 추가했다. 이전 실패 기록은 보존한다. 최신 검증 결과와 실환경 확인 여부는 [검증 기록](rr-agent/VALIDATION.md)을 기준으로 확인한다.

- [설계 폴더와 실제 구현의 대응 관계](docs/STRUCTURE.md)
- [문제 코드의 위치와 원인](docs/KNOWN_ISSUES.md)
- [캡처와 출처](docs/SCREENSHOTS.md)
- [설치·설정·CLI 사용법](rr-agent/README.md)
- [검증 범위와 실패 결과](rr-agent/VALIDATION.md)

```text
KKudrokMCP/
├── rr-agent/              # Python CLI, LangGraph, MCP, Docker sandbox
│   ├── agent/
│   ├── mcp_server/
│   ├── sandbox/
│   ├── deploy/
│   ├── scripts/
│   ├── tests/
│   └── validation/        # 검증 메타데이터
├── docs/
│   └── screenshots/      # 설계·현재 출력·실제 EC2 검증 원본 캡처
└── source-manifest.json  # 복사한 원본 소스의 SHA-256
```

## 실행

분석 서버에 Python 3.11 이상, rrudrok 1.0.1, 실행 중인 Ollama가 필요하다. 생성 코드 실행에는 Docker도 필요하다. 실제 덤프와 rrudrok 결과를 `config.toml`에 등록한 다음 실행한다.

```bash
cd rr-agent
python3 -m venv .venv
. .venv/bin/activate
python -m pip install '.[test]'
ollama pull qwen3:0.6b
docker build -t rr-codeact-runner:1 sandbox
rr-agent --config ./config.toml --mcp
```

모델 없이 고정 조회와 앱 흐름을 확인하려면 `--offline`을 사용한다. JSON 출력의 원인이 모델 프롬프트에 있다는 의미는 아니다.

```bash
python -m unittest discover -s tests -v
```

기록된 최종 자동 테스트는 Windows 호스트에서 93개 통과·skip 0이다. 실제 EC2에서는 기존 Pod 3개·프로세스 6개의 새 덤프 약 1GB를 수집했고 해시 검증을 포함한 분석은 59.85초·종료 0이었다. MCP, Docker 격리·도구 중계, HTML/PDF 생성과 기본 모델 요약 조회는 통과했다. CodeAct의 반복 오류와 1.7B 모델 시간 초과도 함께 기록했다.

원본 덤프, 분석 DB, 비밀 키, 로컬 전용 설정, 가상환경, 대화 기록, 기존 rrudrok Rust 소스는 이 저장소에 포함하지 않았다. 데이터는 실제 서버의 `/data/rr-agent` 등에서 별도로 관리하며 Git 저장소의 폴더 뼈대와 구분한다.
