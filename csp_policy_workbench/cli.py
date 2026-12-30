import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .diff import compare
from .lint import SEVERITIES, lint
from .matching import RESOURCE_TYPES, evaluate
from .parser import parse
from .reports import suggest

COLORS = {
    "critical": "\033[1;91m",
    "high": "\033[91m",
    "medium": "\033[93m",
    "low": "\033[96m",
    "info": "\033[90m",
    "good": "\033[92m",
    "bold": "\033[1m",
}


def read_input(value):
    if value == "-":
        return sys.stdin.read()
    if value.startswith("@"):
        return Path(value[1:]).read_text(encoding="utf-8")
    try:
        path = Path(value)
        if path.is_file():
            return path.read_text(encoding="utf-8")
    except (OSError, ValueError):
        pass
    return value


def read_file(value):
    if value == "-":
        return sys.stdin.read()
    return Path(value[1:] if value.startswith("@") else value).read_text(encoding="utf-8")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="csp-workbench",
        description="Inspect, lint, and compare Content-Security-Policy headers offline.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    def command(name, help_text):
        p = sub.add_parser(name, help=help_text, description=help_text)
        p.add_argument("--json", action="store_true", help="print machine-readable JSON")
        p.add_argument("--color", choices=("auto", "always", "never"), default="auto")
        return p

    p = command("lint", "Lint a policy string, file, or stdin (-).")
    p.add_argument("policy")
    p.add_argument("--fail-on", choices=SEVERITIES,
                   help="exit with status 1 if a finding has this severity or higher")

    p = command("check", "Check whether a resource would load under a policy.")
    p.add_argument("policy")
    p.add_argument("resource", nargs="?", default="")
    p.add_argument("-t", "--type", choices=list(RESOURCE_TYPES), default="script")
    p.add_argument("-o", "--origin", default="https://example.com")
    p.add_argument("--nonce")
    p.add_argument("--integrity", help="integrity metadata for an external script")
    p.add_argument("--inline", action="store_true", help="evaluate inline script or style")
    p.add_argument("--content", help="exact inline content")
    p.add_argument("--dynamic", action="store_true", help="script was inserted by another script")
    p.add_argument("--redirected", action="store_true", help="resource was reached through a redirect")

    p = command("suggest", "Generate a policy from violation reports in a JSON file.")
    p.add_argument("reports", help="JSON report file, or - for stdin")
    p.add_argument("--base", help="baseline policy string or file")
    p.add_argument("--mode", choices=("observed", "merge"), default="observed",
                   help="observed: build from reports; merge: clean the baseline and add reported resources")

    p = command("diff", "Compare two policies.")
    p.add_argument("before")
    p.add_argument("after")
    p.add_argument("--all", action="store_true", help="include unchanged directives")

    p = sub.add_parser("serve", help="Start the local web interface.")
    p.add_argument("-p", "--port", type=int, default=8765)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "serve":
        from .server import serve
        if not 0 <= args.port <= 65535:
            print("error: port must be between 0 and 65535", file=sys.stderr)
            return 2
        try:
            serve(args.port)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0

    color = args.color == "always" or (
        args.color == "auto" and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    )

    def paint(text, kind):
        return f"{COLORS[kind]}{text}\033[0m" if color and kind in COLORS else str(text)

    def sources(values):
        if values is None:
            return "(absent)"
        return " ".join(values) if values else "(empty)"

    try:
        if args.command == "lint":
            text = read_input(args.policy)
            result = lint(text)
            if args.json:
                result["parsed"] = [p.to_dict() for p in parse(text)]
                print(json.dumps(result, indent=2))
            else:
                kind = "good" if result["score"] >= 80 else "medium" if result["score"] >= 50 else "high"
                print(paint(f"Grade {result['grade']}  ({result['score']}/100)", kind))
                policies = parse(text)
                print(f"{len(policies)} {'policy' if len(policies) == 1 else 'policies'}, "
                      f"{len(result['findings'])} {'finding' if len(result['findings']) == 1 else 'findings'}\n")
                for i, p in enumerate(policies, 1):
                    if len(policies) > 1 or p.report_only:
                        print(paint(f"Policy {i}" + (" (report only)" if p.report_only else ""), "bold"))
                    width = max((len(n) for n in p.directives), default=0)
                    for name, values in p.directives.items():
                        print(f"  {name:<{width}}  {sources(values) if values else ''}".rstrip())
                    reporting = p.reporting()
                    if reporting:
                        print(f"  Reporting via {reporting['directive']}: {', '.join(reporting['targets'])}")
                    print()
                for f in result["findings"]:
                    where = f" [{f['directive']}]" if f["directive"] else ""
                    if len(policies) > 1:
                        where = f" (policy {f['policy']})" + where
                    print(f"{paint(f['severity'].upper().ljust(8), f['severity'])}{where} {f['message']}")
                    print(f"          Fix: {f['fix']}")
            if args.fail_on:
                limit = SEVERITIES.index(args.fail_on)
                if any(SEVERITIES.index(f["severity"]) <= limit for f in result["findings"]):
                    return 1
            return 0

        if args.command == "check":
            inline = args.inline or args.type.endswith("-attr")
            content = args.content
            result = evaluate(
                read_input(args.policy), args.resource, args.type, args.origin,
                nonce=args.nonce, inline=inline, content=content,
                integrity=args.integrity, dynamic=args.dynamic, redirected=args.redirected,
            )
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                label = paint("ALLOWED", "good") if result["allowed"] else paint("BLOCKED", "high")
                print(f"{label}  {args.type}  {result['resource']}")
                print(f"Page origin: {result['origin']}")
                for r in result["results"]:
                    status = "allowed" if r["allowed"] else "blocked"
                    suffix = ", report only" if r["report_only"] else ""
                    print(f"  Policy {r['policy']} ({status}{suffix}): "
                          f"{r['directive'] or 'unrestricted'}")
                    if r["matched"]:
                        print(f"    Matched: {r['matched']}")
                    print(f"    {r['reason']}")
            return 0 if result["allowed"] else 1

        if args.command == "suggest":
            result = suggest(
                read_file(args.reports),
                base_policy=read_input(args.base) if args.base else None,
                mode=args.mode,
            )
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(paint(f"{result['total']} violation reports ({', '.join(result['formats'])})", "bold"))
                for group in result["groups"]:
                    print(f"\n{paint(group['directive'], 'bold')} ({group['count']})")
                    for e in group["entries"]:
                        target = e["source"] or "not added"
                        print(f"  {e['count']:>3} x  {e['blocked'] or '(empty)'}  ->  {target}")
                print("\n" + paint(
                    f"Suggested policy: grade {result['lint']['grade']} ({result['lint']['score']}/100)",
                    "bold",
                ))
                print(f"  Content-Security-Policy: {result['policy']}")
                if result["warnings"]:
                    print("\nNotes:")
                    for w in result["warnings"]:
                        print(f"  - {w}")
            return 0

        if args.command == "diff":
            before, after = read_input(args.before), read_input(args.after)
            result = compare(before, after)
            if args.json:
                print(json.dumps(result, indent=2))
                return 0
            a, b = lint(before), lint(after)
            print(f"Grade: {a['grade']} ({a['score']}/100) -> {b['grade']} ({b['score']}/100)")
            if result["identical"]:
                print("No directive changes.")
                return 0
            for pair in result["policies"]:
                if len(result["policies"]) > 1:
                    print(f"\nPolicy {pair['policy']}")
                if pair["disposition_changed"]:
                    print("  Enforcement mode changed.")
                for c in pair["changes"]:
                    if c["status"] == "unchanged" and not args.all:
                        continue
                    print()
                    print(paint(f"{c['directive']}  ({c['status']})", "bold"))
                    if c["status"] == "added":
                        print(paint(f"  + {sources(c['after'])}", "good"))
                    elif c["status"] == "removed":
                        print(paint(f"  - {sources(c['before'])}", "high"))
                    elif c["status"] == "unchanged":
                        print(f"    {sources(c['after'])}")
                    else:
                        for v in c["removed"]:
                            print(paint(f"  - {v}", "high"))
                        for v in c["added"]:
                            print(paint(f"  + {v}", "good"))
                    for note in c["notes"]:
                        print(paint(f"    Note: {note}", "medium"))
            return 0
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
