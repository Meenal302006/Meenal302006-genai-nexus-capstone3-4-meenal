#!/usr/bin/env python3
"""Interactive terminal chat for the Veldra Incident Response Agent.

Usage:
    python chat.py --user EMPLOYEE_ID

Example:
    python chat.py --user E1071
"""
from __future__ import annotations

import argparse
import sys
import uuid

from agent.core import close_session, respond

EXIT_COMMANDS = {"exit", "quit", "q", ":q", "/exit", "/quit"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Chat interactively with the Veldra Incident Response Agent."
    )
    parser.add_argument(
        "--user",
        required=True,
        help="Your Veldra employee ID (for example: E1071, E1088, E2604).",
    )
    parser.add_argument(
        "--session",
        default=None,
        help="Optional session ID (a new UUID is generated automatically if omitted).",
    )
    args = parser.parse_args(argv)

    employee_id = args.user.strip().upper()
    session_id = args.session or f"chat-{employee_id}-{uuid.uuid4().hex[:8]}"

    print("=" * 68)
    print("  Veldra Incident Response Agent")
    print(f"  User:    {employee_id}")
    print(f"  Session: {session_id}")
    print("  Type your message below. Type 'exit' or 'quit' to end the session.")
    print("=" * 68)
    print()

    try:
        while True:
            try:
                message = input(f"[{employee_id}] > ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nExiting chat session.")
                break

            if not message:
                continue

            if message.lower() in EXIT_COMMANDS:
                print("Goodbye! Closing MCP server connection...")
                break

            print("\nAgent is investigating...\n")
            try:
                reply = respond(session_id, employee_id, message)
                print(f"[Agent] {reply}\n")
            except Exception as exc:
                print(f"[Error] {exc}\n", file=sys.stderr)
    finally:
        close_session(session_id)

    return 0


if __name__ == "__main__":
    sys.exit(main())
