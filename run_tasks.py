#!/usr/bin/env python3
"""Run the Veldra Incident Response Agent on a tasks JSON file.

Usage:
    python run_tasks.py <tasks_file> <results_file>

Reads a JSON list of tasks (each with `id` and `messages`), runs each task in
its own isolated session so conversations never leak between tasks, and writes
the replies in the exact format expected by `data/score.py`.
"""
from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

from agent.core import close_session, respond


def run_tasks(tasks_file: str, results_file: str) -> int:
    tasks_path = Path(tasks_file)
    results_path = Path(results_file)

    with tasks_path.open("r", encoding="utf-8") as fh:
        tasks = json.load(fh)

    if not isinstance(tasks, list):
        raise ValueError(f"Expected a JSON list of tasks in {tasks_path}")

    results: list[dict] = []

    for task in tasks:
        task_id = str(task["id"])
        messages = task.get("messages", [])
        # Use a unique session_id per task so conversations stay isolated.
        session_id = f"task-{task_id}"
        replies: list[str] = []

        try:
            for msg in messages:
                user = str(msg["user"])
                text = str(msg["text"])
                try:
                    reply = respond(session_id, user, text)
                except Exception as exc:
                    print(
                        f"[run_tasks] Error in task {task_id} for user {user}: {exc}",
                        file=sys.stderr,
                    )
                    traceback.print_exc(file=sys.stderr)
                    reply = f"Error processing request: {exc}"
                replies.append(str(reply))
        finally:
            # Always clean up the session's MCP subprocess and state.
            close_session(session_id)

        results.append({"id": task_id, "replies": replies})

        # Save progress incrementally so partial errors never corrupt output.
        results_path.parent.mkdir(parents=True, exist_ok=True)
        with results_path.open("w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2, ensure_ascii=False)

    # Ensure output file is written even if tasks list is empty.
    results_path.parent.mkdir(parents=True, exist_ok=True)
    with results_path.open("w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2, ensure_ascii=False)

    return 0


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 2:
        print("Usage: python run_tasks.py <tasks_file> <results_file>", file=sys.stderr)
        return 2
    return run_tasks(args[0], args[1])


if __name__ == "__main__":
    sys.exit(main())
