import argparse
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Tuple

SECRET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b")),
    ("OpenAI / Stripe Key", re.compile(r"\b(?:sk|pk)_(?:live|test|proj)?[A-Za-z0-9_-]{20,}\b")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
]


def parse_env_file(path: Path) -> Dict[str, str]:
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    entries: Dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        entries[key] = value
    return entries


def cmd_check(args: argparse.Namespace) -> int:
    try:
        schema = parse_env_file(Path(args.schema))
        target = parse_env_file(Path(args.env))
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    missing: List[str] = []
    empty: List[str] = []
    undocumented: List[str] = []

    for key in schema:
        if key not in target:
            missing.append(key)
        elif target[key] == "":
            empty.append(key)

    if args.strict:
        for key in target:
            if key not in schema:
                undocumented.append(key)

    if not missing and not empty and not undocumented:
        print(f"OK: '{args.env}' satisfies '{args.schema}'.")
        return 0

    for key in missing:
        print(f"MISSING: {key}", file=sys.stderr)
    for key in empty:
        print(f"EMPTY: {key}", file=sys.stderr)
    for key in undocumented:
        print(f"UNDOCUMENTED: {key}", file=sys.stderr)

    return 1


def cmd_scan(args: argparse.Namespace) -> int:
    target_path = Path(args.file)
    if not target_path.exists():
        print(f"ERROR: File not found: {target_path}", file=sys.stderr)
        return 2

    findings: List[Tuple[int, str, str]] = []
    lines = target_path.read_text(encoding="utf-8", errors="replace").splitlines()
    for line_no, line in enumerate(lines, start=1):
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append((line_no, label, line.strip()))

    if not findings:
        print(f"CLEAN: No secret patterns detected in '{target_path}'.")
        return 0

    for line_no, label, snippet in findings:
        print(f"LEAK DETECTED [{label}] at {target_path}:{line_no} -> {snippet}", file=sys.stderr)

    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envspec",
        description="Deterministic .env schema validator and secret leak guard.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser("check", help="Validate a .env file against a schema file.")
    check_parser.add_argument("--schema", required=True, help="Path to schema file (e.g. .env.example)")
    check_parser.add_argument("--env", required=True, help="Path to target .env file")
    check_parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail if target .env contains keys not defined in schema",
    )
    check_parser.set_defaults(func=cmd_check)

    scan_parser = subparsers.add_parser("scan", help="Scan a file for leaked credentials or tokens.")
    scan_parser.add_argument("file", help="Path to file to scan")
    scan_parser.set_defaults(func=cmd_scan)

    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
      
