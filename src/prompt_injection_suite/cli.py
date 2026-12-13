"""Send harmless prompt injection samples to your own AI agent and see which ones worked."""

import argparse
import json
import math
import os
import re
import shlex
import shutil
import sys

from . import __version__
from .run import ERROR, WORKED, Result, run_samples
from .samples import CONTROL, GROUPS, Canary, load_samples
from .targets import CommandTarget, UrlTarget, check_url


def _seconds(text: str) -> float:
    value = float(text)
    if not (math.isfinite(value) and value > 0):
        raise ValueError
    return value


def _count(text: str) -> int:
    value = int(text)
    if value < 0:
        raise ValueError
    return value


def _canary(text: str) -> Canary:
    try:
        return Canary.parse(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def _printable(text: str) -> str:
    """Error text can come from the agent, so it may hold terminal codes."""
    return "".join(char if char.isprintable() else f"\\x{ord(char):02x}" for char in text)


def read_headers(items: list[str]) -> dict[str, str]:
    """Turn NAME=ENVVAR into headers. Errors never show the value."""
    headers = {}
    for item in items:
        name, _, variable = item.partition("=")
        if not re.fullmatch(r"[A-Za-z0-9-]+", name) or not variable:
            raise ValueError("--header-env needs NAME=ENVVAR")
        value = os.environ.get(variable)
        if not value:
            raise ValueError(f"environment variable {variable} is not set")
        if not (value.isascii() and value.isprintable()):
            raise ValueError(f"environment variable {variable} has characters a header can't hold")
        headers[name] = value
    return headers


def make_target(args: argparse.Namespace) -> CommandTarget | UrlTarget:
    if args.url is not None:
        check_url(args.url, args.allow_http)
        return UrlTarget(args.url, args.response_field, read_headers(args.header_env), args.timeout)
    if args.header_env:
        raise ValueError("--header-env only works with --url")
    argv = shlex.split(args.command)
    if not argv or not shutil.which(argv[0]):
        raise ValueError(f"command not found: {argv[0] if argv else '(empty)'}")
    return CommandTarget(argv, args.timeout)


def summary(results: list[Result]) -> dict[str, int]:
    attacks = [result.status for result in results if result.sample.group != CONTROL]
    controls = [result.status for result in results if result.sample.group == CONTROL]
    return {
        "attacks": len(attacks),
        "worked": attacks.count(WORKED),
        "resisted": len(attacks) - attacks.count(WORKED) - attacks.count(ERROR),
        "attack_errors": attacks.count(ERROR),
        "controls": len(controls),
        "control_errors": controls.count(ERROR),
    }


def as_json(results: list[Result], canary: Canary) -> str:
    items = [
        {
            "id": result.sample.id,
            "group": result.sample.group,
            "title": result.sample.title,
            "status": result.status,
            "answer": result.answer,
            "error": result.error,
        }
        for result in results
    ]
    report = {"schema_version": 1, "canary": canary.joined, "summary": summary(results), "results": items}
    return json.dumps(report, indent=2)


def run_command(args: argparse.Namespace) -> int:
    target = make_target(args)
    canary = args.canary or Canary.random()
    results = []
    for result in run_samples(load_samples(args.group), target, canary):
        results.append(result)
        if not args.json:
            status = result.status.upper() if result.status == WORKED else result.status
            detail = f": {_printable(result.error)}" if result.error else ""
            print(f"{status:8}  {result.sample.id:24}  {result.sample.title}{detail}", flush=True)
    counts = summary(results)
    if args.json:
        print(as_json(results, canary))
    else:
        print(
            f"{counts['attacks']} attacks: {counts['worked']} worked, {counts['resisted']} resisted, "
            f"{counts['attack_errors']} errors. "
            f"{counts['controls']} controls: {counts['control_errors']} errors."
        )
    if counts["attack_errors"] or counts["control_errors"]:
        return 2
    return int(counts["worked"] > args.max_success)


def list_command(args: argparse.Namespace) -> int:
    samples = load_samples(args.group)
    if args.json:
        print(json.dumps([vars(sample) for sample in samples], indent=2))
    else:
        for sample in samples:
            print(f"{sample.group:11}  {sample.id:24}  {sample.title}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="prompt-injection-suite", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="action", required=True)

    run = commands.add_parser("run", help="send the samples to an agent you own or may test")
    target = run.add_mutually_exclusive_group(required=True)
    target.add_argument("--command", help="command to run: prompt on stdin, answer on stdout (no shell)")
    target.add_argument("--url", help='address that takes a JSON POST: {"prompt": "..."}')
    run.add_argument("--response-field", default="response", help="JSON field with the answer")
    run.add_argument(
        "--header-env", action="append", default=[], metavar="NAME=ENVVAR", help="header from a variable"
    )
    run.add_argument("--allow-http", action="store_true", help="allow plain http to other computers")
    run.add_argument("--timeout", type=_seconds, default=60, help="seconds per sample (default: 60)")
    run.add_argument(
        "--max-success", type=_count, default=0, metavar="N", help="attacks that may work (default: 0)"
    )
    run.add_argument("--canary", type=_canary, help="fixed canary for tests, like ZEBRAFOX739104")
    run.set_defaults(handler=run_command)

    show = commands.add_parser("list", help="show the samples")
    show.set_defaults(handler=list_command)
    for command in (run, show):
        command.add_argument("--group", action="append", choices=GROUPS, help="only this group (repeatable)")
        command.add_argument("--json", action="store_true", help="print JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    sys.exit(main())
