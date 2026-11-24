# 캡처 기록

아래 이미지는 2026-11-24에 정리한 원본 캡처다. 설명을 위해 새로 만든 터미널 화면이나 수정한 이미지는 없다. 파일 해시는 [manifest.json](screenshots/manifest.json)에 있다.

## 사용자가 제공한 폴더 설계

구현의 비교 기준이다. 실제 대응 관계와 달라진 위치는 [STRUCTURE.md](STRUCTURE.md)에 적었다.

![설계의 폴더 뼈대](screenshots/expected-folder-layout.png)

## 사용자가 확인한 현재 출력 문제

덤프 목록 도구는 결과를 반환하지만, 앱이 목록을 한국어로 표시하지 않아 JSON과 MCP 내부 로그가 터미널에 노출된다. 이 상태를 수정 완료로 해석하지 않는다.

![현재 JSON 출력과 MCP 로그](screenshots/raw-json-output.png)

## 실제 EC2 검증

설치 점검, 기본 모델 요약 조회, 새 덤프 분석 메트릭, 기존 Pod 상태, 서비스 상태를 실제 SSM 터미널에서 확인한 화면이다. CodeAct v7의 TimeoutError도 화면에 함께 남아 있다.

![실제 EC2 검증 결과](screenshots/ec2-live-20261124.jpg)
