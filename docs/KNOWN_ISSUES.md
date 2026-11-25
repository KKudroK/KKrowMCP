# 현재 알려진 문제

2026-11-25 수정: 일반 CLI의 서버·목록·고정 조회는 확인된 값을 사람이 읽는 형태로 표시한다. `--json`은 구조화된 결과를 유지한다. MCP의 정상 요청 INFO 로그도 줄였다.

CodeAct는 최종 `facts`에 이번 조사에서 실제 조회한 근거 ID와 JSON pointer만 받는다. 앱이 원래 값을 읽어 표시하며, 없는 필드·가짜 ID·다른 run·과장된 자유 문장을 허용하지 않는다. 조회 성공과 최종 검증 실패도 구분한다. 실제 모델 검증 결과는 [VALIDATION](../rr-agent/VALIDATION.md)에 기록한다.

커밋 `47722f3`의 실제 EC2 재검증에서 디스크·요약·CodeAct 3개 CLI가 종료 0, stderr 없음으로 끝났다. CodeAct는 세션·변조 각 1건을 조회하고 원본 `comm` 값을 검증해 표시했다. 이 시험에서 JSON 노출과 기존의 최종 답변 검증 실패는 재현되지 않았다.

남은 제한은 CPU 속도와 검증 범위다. 디스크 174.918초(재시작 후 모델 로딩 포함), 요약 9.426초, CodeAct 127.114초였으며 30초 목표는 미달이다. 모든 질문이나 자유로운 인과 추론의 안정성을 검증한 것은 아니다. 기존 `lab-move` DB만 사용했고 새 덤프 수집·분석은 실행하지 않았다.

아래는 **2026-11-24의 수정 전 기록**이다. 당시 캡처와 실패 원인을 보존한다.

## 덤프 목록이 JSON으로 출력됨

![실제 JSON 출력 화면](screenshots/raw-json-output.png)

`지금 분석할 수 있는 덤프 뭐 있어?`는 서버의 덤프 목록 조회로 올바르게 연결됐다. JSON 노출은 사용자의 질문이나 프롬프트를 다듬지 않은 탓이 아니라 앱의 표시 처리 때문이다.

1. [서버 cell](../rr-agent/agent/cells/server.py#L1)이 도구 결과를 그대로 반환한다.
2. [graph.py의 실행 분기](../rr-agent/agent/graph.py#L175)는 고정 분석 조회에만 설명을 생성한다. 서버 목록에는 사람이 읽을 `message`를 만들지 않는다.
3. [기본 결과 렌더러](../rr-agent/agent/graph.py#L268)가 `message` 없는 결과를 JSON 문자열로 만들고, [CLI 표시 함수](../rr-agent/cli.py#L23)가 그대로 출력한다.

필요한 개선은 목록·상태 결과의 필드를 한국어 문장이나 표로 표시하는 앱 포매터다. 예를 들어 `등록된 덤프 1개: lab-move-20261124 — 노드 1개, Pod 덤프 3개`로 표시할 수 있다. `--json`은 구조화된 원본 출력을 유지하면 된다. 이 개선은 아직 반영하지 않았다.

[list_dumps의 `available=true`](../rr-agent/mcp_server/service.py#L161)는 등록된 case 파일을 읽고 목록 정보를 얻었다는 뜻이다. 전체 입력 검사나 payload 해시 검증을 통과했다는 의미로 표시하면 안 된다.

## MCP 내부 요청 로그가 터미널에 섞임

`Processing request of type ListToolsRequest`, `CallToolRequest`는 답변이 아니라 MCP의 정상 요청 로그다. 현재 [FastMCP 생성부](../rr-agent/mcp_server/server.py#L27)는 로그 수준을 명시하지 않으며, [stdio 연결](../rr-agent/mcp_server/client.py#L114)은 자식 서버의 stderr를 터미널에 전달한다.

일반 대화에서는 정상 요청의 INFO 로그를 줄이고 경고·오류는 남기도록 로그 수준을 설정할 필요가 있다. 현재는 이 변경도 미반영 상태다.

## 고정 조회의 답변이 자유로운 한국어 설명은 아님

[설명 프롬프트](../rr-agent/agent/graph.py#L247)는 출처의 짧은 원문 발췌와 근거 ID만 허용한다. 번역·바꾸어 쓰기·새로운 해석은 허용하지 않으며, 검증에 실패하면 [원래 구조화 결과로 돌아간다](../rr-agent/agent/graph.py#L262). 따라서 한국어 질문을 이해해 도구를 골라도 영어 발췌나 JSON이 나올 수 있다.

운영 목록의 한국어 표시와 포렌식 결과의 해석은 다른 개선 과제다. 자연스러운 답변을 만들기 위해 근거 검증을 없애거나 MEDIUM 추론을 HIGH로 올려서는 안 된다.

## CodeAct 실모델 조사는 안정성 검증 미통과

실제 CPU EC2에서 덤프 수집·해시 검증 분석·MCP 조회·Docker 격리와 도구 중계·HTML/PDF 생성은 확인했다. 이 결과만으로 모델의 CodeAct 조사가 정상이라고 판정할 수는 없다.

- Qwen3 0.6B는 한국어 서버·고정 조회를 통과했지만 CodeAct에서 잘못된 선택자를 반복해 한도에 도달했다.
- 1.7B도 기본 조회는 통과했지만 CodeAct에서는 helper import 오류를 반복하거나 응답 시간이 초과됐다. 최종 CLI 검증도 180초 설정에서 `TimeoutError`·종료 1로 끝났다.
- 현재 기본값은 요약 조회를 다시 확인한 0.6B다. 모델 응답 대기는 90초이며 Docker 실행은 별도로 60초·1CPU·512MiB 제한을 적용한다.

[CodeAct 최종 답변](../rr-agent/agent/cells/query_codeact.py#L71)도 정확한 출처 발췌와 인용 검사를 요구한다. [동일 코드·관측 반복 중단](../rr-agent/agent/cells/query_codeact.py#L127) 같은 보호 장치를 추가했지만 실모델 조사 성공을 보장하지 않는다. 자동 테스트 통과, Docker 실행 성공, 최종 답변의 근거 검증, 질문에 대한 답변 품질을 구분해야 한다.

![실제 EC2 검증 화면](screenshots/ec2-live-20261124.jpg)
