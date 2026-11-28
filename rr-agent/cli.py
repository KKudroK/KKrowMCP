from __future__ import annotations

import argparse
import json
import sys
import threading
from contextlib import nullcontext
from pathlib import Path

from agent import InvestigationAgent
from mcp_server.service import Service


def _reader():
    try:
        from prompt_toolkit import PromptSession
        session = PromptSession()
        return session.prompt
    except ImportError:
        return input


def _display(result):
    if result.get("status") == "approval_required":
        # The answer node writes what will happen; JSON stays available via --json.
        from agent.approve import approval_prompt
        print(result.get("message") or approval_prompt(result.get("approval", {})))
    else:
        print(result.get("message") or "결과를 표시하지 못했습니다. --json으로 상세 결과를 확인해 주세요.")


def _warm_up(agent):
    """Load the model in the background so the first question is not a cold start."""
    import time
    started = time.monotonic()
    ready = agent.warm_up()
    print(f"\n모델 준비 완료 ({time.monotonic() - started:.0f}초)" if ready else "\n모델을 미리 올리지 못했습니다. 첫 질문이 느릴 수 있습니다.")


def _close(service):
    close = getattr(service, "close", None)
    if close is not None:
        close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="rrudrok 로컬 대화형 조사 에이전트")
    parser.add_argument("--config", type=Path, default=Path.cwd()/"config.toml")
    parser.add_argument("--once", help="질문 하나를 실행하고 종료; 승인 작업은 대기 상태로만 표시")
    parser.add_argument("--offline", action="store_true", help="Ollama 없이 고정 경로와 앱 흐름만 확인")
    parser.add_argument("--run", help="초기 분석 run 이름")
    parser.add_argument("--case", help="초기 case 이름")
    parser.add_argument("--json", action="store_true", help="구조화된 응답 출력")
    parser.add_argument("--mcp", action="store_true", help="별도 MCP 서버와 stdio로 통신; 기본은 프로세스 내 진단 경로")
    args = parser.parse_args(argv)
    service = None
    try:
        if args.mcp:
            from mcp_server.client import MCPClientService
            service = MCPClientService.from_config(args.config)
        else:
            service = Service.from_config(args.config)
        agent = InvestigationAgent(service, offline=args.offline)
        if args.case:
            agent.handle("/case " + args.case)
        if args.run:
            agent.handle("/use " + args.run)
    except (OSError, ValueError, ImportError, RuntimeError) as exc:
        if service is not None:
            _close(service)
        print(f"설정을 읽을 수 없습니다: {exc}", file=sys.stderr)
        return 2
    if args.once is not None:
        try:
            result = agent.handle(args.once)
            print(json.dumps(result, ensure_ascii=False, indent=2)) if args.json else _display(result)
            return 1 if result.get("status") == "error" else 0
        finally:
            _close(service)
    print("rr-agent · /help 도움말 · /use RUN_ID 결과 선택 · /quit 종료")
    if args.offline:
        print("offline: 모델 응답과 코드 생성을 사용하지 않습니다.")
    read = _reader()
    stopped = threading.Event()

    def monitor():
        while not stopped.wait(3):
            for notification in agent.poll_notifications():
                print(json.dumps(notification, ensure_ascii=False) if args.json else "\n" + notification["message"])

    try:
        from prompt_toolkit.patch_stdout import patch_stdout
        output_context = patch_stdout()
    except ImportError:
        output_context = nullcontext()
    with output_context:
        monitor_thread = threading.Thread(target=monitor, name="rr-agent-jobs", daemon=True)
        monitor_thread.start()
        if not args.offline:
            print("모델을 메모리에 올리고 설명서를 미리 읽는 중입니다. 준비되기 전에 물어보면 첫 답이 늦을 수 있습니다.")
            threading.Thread(target=_warm_up, args=(agent,), name="rr-agent-warmup", daemon=True).start()
        try:
            while True:
                try:
                    question = read("rr> ").strip()
                    if question in ("/quit", "/exit", "quit", "exit"):
                        break
                    result = agent.handle(question)
                    if args.json:
                        print(json.dumps(result, ensure_ascii=False, indent=2))
                    else:
                        _display(result)
                    if result.get("status") == "approval_required":
                        consent = read("이 작업을 실행할까요? [y/N] ").strip().lower() == "y"
                        # Only this explicit UI response reaches the approval API.
                        result = agent.resume_approval(consent)
                        print(json.dumps(result, ensure_ascii=False, indent=2)) if args.json else _display(result)
                except (EOFError, KeyboardInterrupt):
                    print()
                    if agent.state["pending"]:
                        agent.resume_approval(False)
                    break
        finally:
            stopped.set()
            monitor_thread.join(timeout=1)
            _close(service)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
