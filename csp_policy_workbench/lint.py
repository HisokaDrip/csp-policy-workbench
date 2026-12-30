import base64
from dataclasses import asdict, dataclass

from .parser import (
    KNOWN_DIRECTIVES, SOURCE_DIRECTIVES, KEYWORDS, has_keyword,
    inline_state, parse, parse_source,
)

SEVERITIES = ("critical", "high", "medium", "low", "info")
PENALTIES = {"critical": 40, "high": 25, "medium": 12, "low": 5, "info": 0}

# Hosts that serve arbitrary third-party code or JSONP endpoints. This is a
# small sample, not an exhaustive bypass list.
BROAD_HOSTS = {
    "ajax.googleapis.com": "hosts many JavaScript libraries",
    "www.googleapis.com": "serves JSONP-capable APIs",
    "maps.googleapis.com": "serves JSONP-capable APIs",
    "apis.google.com": "hosts shared Google JavaScript",
    "www.google.com": "exposes JSONP-capable endpoints",
    "accounts.google.com": "exposes JSONP-capable endpoints",
    "cdnjs.cloudflare.com": "hosts arbitrary versions of public libraries",
    "cdn.jsdelivr.net": "serves public npm and GitHub packages",
    "unpkg.com": "serves public npm packages",
    "esm.sh": "serves public npm packages",
    "cdn.skypack.dev": "serves public npm packages",
    "code.jquery.com": "hosts many JavaScript libraries",
    "maxcdn.bootstrapcdn.com": "hosts public JavaScript libraries",
    "stackpath.bootstrapcdn.com": "hosts public JavaScript libraries",
    "raw.githubusercontent.com": "serves user-controlled files",
    "gist.githubusercontent.com": "serves user-controlled files",
    "storage.googleapis.com": "can serve user-uploaded content",
    "s3.amazonaws.com": "can serve user-uploaded content",
}


@dataclass
class Finding:
    severity: str
    code: str
    directive: str | None
    message: str
    fix: str
    source: str | None = None
    policy: int = 1


def _covers(pattern, host):
    if pattern == "*":
        return True
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])
    return pattern == host


def broad_host(source):
    s = parse_source(source) if isinstance(source, str) else source
    if s.kind != "host" or s.host == "*":
        return None
    if s.path and not s.path.endswith("/"):
        return None
    for host, reason in BROAD_HOSTS.items():
        if _covers(s.host, host):
            return host, reason
    return None


def grade_for(score):
    for threshold, grade in ((97, "A+"), (90, "A"), (80, "B"), (65, "C"), (50, "D")):
        if score >= threshold:
            return grade
    return "F"


def _score(findings):
    score = max(0, 100 - sum(PENALTIES[f.severity] for f in findings))
    if any(f.severity == "critical" for f in findings):
        score = min(score, 49)
    elif any(f.severity == "high" for f in findings):
        score = min(score, 79)
    return score


def lint_policy(policy, index=1):
    findings = []
    seen = set()

    def add(severity, code, directive, message, fix, source=None, key=None):
        k = key or (code, directive, source)
        if k in seen:
            return
        seen.add(k)
        findings.append(Finding(severity, code, directive, message, fix, source, index))

    d = policy.directives

    for w in policy.warnings:
        add("low", w["code"], w["directive"], w["message"],
            "Remove or correct the ignored directive.")

    for name, values in d.items():
        if name not in KNOWN_DIRECTIVES:
            add("low", "unknown-directive", name,
                f"Unknown directive {name}; browsers may ignore it.",
                "Check the directive name for typos.")
            continue
        if name not in SOURCE_DIRECTIVES:
            continue
        for v in values:
            s = parse_source(v)
            bare = v.lower()
            if f"'{bare}'" in KEYWORDS:
                add("medium", "unquoted-keyword", name,
                    f"{v} is missing single quotes, so browsers interpret it as a hostname.",
                    f"Use '{bare}' with single quotes.", v)
            elif s.kind == "invalid":
                if name == "frame-ancestors":
                    fix = "Remove the invalid expression or replace it with an origin."
                else:
                    fix = "Remove the invalid expression or correct its syntax."
                add("medium", "invalid-source", name,
                    f"{v} is not a valid source expression and is ignored.", fix, v)
            if s.kind == "nonce" and len(s.value.rstrip("=")) < 22:
                add("low", "short-nonce", name,
                    "This nonce is shorter than the recommended 128 bits.",
                    "Generate a fresh nonce of at least 16 random bytes for every response.", v)
            if s.kind == "hash":
                expected = {"sha256": 32, "sha384": 48, "sha512": 64}[s.algorithm]
                normalized = s.value.replace("-", "+").replace("_", "/")
                try:
                    raw = base64.b64decode(normalized + "=" * (-len(normalized) % 4), validate=True)
                except ValueError:
                    raw = b""
                if len(raw) != expected:
                    add("medium", "invalid-hash", name,
                        f"The {s.algorithm} hash has an invalid length or encoding.",
                        "Use the base64-encoded digest of the exact script or style content.", v)
        if has_keyword(values, "none") and len(values) > 1:
            add("low", "redundant-none", name,
                "'none' has no effect when combined with other sources.",
                "Keep either 'none' alone or the other sources.")
        if name == "frame-ancestors":
            for v in values:
                s = parse_source(v)
                if v == "*" or s.kind == "scheme" or (s.kind == "host" and s.host == "*"):
                    add("medium", "broad-frame-ancestors", name,
                        f"{v} lets many sites embed this page.",
                        "Use frame-ancestors 'none' or 'self', or list specific parent origins.", v)

    if "default-src" not in d:
        add("medium", "missing-default-src", "default-src",
            "There is no default-src fallback; resource types without their own directive are unrestricted.",
            "Add default-src 'self' or default-src 'none'.")

    script_checks = ["script-src-elem", "script-src-attr"]
    script_governors = {}
    for target in script_checks:
        gov, values = policy.effective(target)
        if gov is None:
            add("critical", "unrestricted-script", target,
                f"No directive restricts {target}; injected scripts can run freely.",
                "Add script-src with a nonce or hashes, or set default-src 'self'.",
                key=("unrestricted-script", None, None))
        else:
            script_governors.setdefault(gov, values)

    for gov, values in script_governors.items():
        strict = has_keyword(values, "strict-dynamic")
        targets = [t for t in script_checks if policy.effective(t)[0] == gov]
        for target in targets:
            state = inline_state(target, values)
            if state == "all":
                unsafe = next(v for v in values if v.lower() == "'unsafe-inline'")
                add("critical", "unsafe-inline", gov,
                    f"{gov} allows arbitrary inline scripts.",
                    "Remove 'unsafe-inline' and use per-response nonces or hashes.",
                    unsafe, key=("unsafe-inline", gov, None))
            elif state == "overridden":
                unsafe = next(v for v in values if v.lower() == "'unsafe-inline'")
                add("info", "ignored-unsafe-inline", gov,
                    f"'unsafe-inline' in {gov} is ignored by CSP3 browsers because nonces, hashes, or 'strict-dynamic' are present.",
                    "Keep it only if you need a fallback for very old browsers; otherwise remove it.",
                    unsafe, key=("ignored-unsafe-inline", gov, None))

        if "script-src-attr" in targets and has_keyword(values, "unsafe-hashes"):
            add("low", "unsafe-hashes", gov,
                "Hashes are also accepted for inline event-handler attributes.",
                "Move event handlers into script files and remove 'unsafe-hashes'.")

        if strict and not any(parse_source(v).kind in ("nonce", "hash") for v in values):
            add("medium", "strict-dynamic-without-token", gov,
                "'strict-dynamic' is set without a nonce or hash, so parser-inserted scripts cannot start a trust chain.",
                "Add a nonce or hash for the initial scripts.")

        for v in values:
            s = parse_source(v)
            severity = None
            code = None
            message = ""
            fix = ""
            if v == "*" or (s.kind == "host" and s.host == "*"):
                severity, code = "high", "wildcard-script"
                message = f"{gov} allows scripts from any host through {v}."
                fix = "Replace the wildcard with specific hosts, nonces, or hashes."
            elif s.kind == "scheme":
                if s.scheme == "http":
                    severity, code = "high", "http-script"
                    message = f"{gov} allows scripts from every HTTP and HTTPS host."
                    fix = "Replace http: with specific HTTPS hosts, nonces, or hashes."
                elif s.scheme == "data":
                    severity, code = "high", "data-script"
                    message = f"{gov} allows data: scripts, which can carry injected code."
                    fix = "Remove data: from script sources."
                elif s.scheme in ("https", "blob", "filesystem", "ws", "wss"):
                    severity, code = "high", "broad-script-scheme"
                    message = f"{gov} allows scripts from the entire {s.scheme}: scheme."
                    fix = "Replace the scheme with specific hosts, nonces, or hashes."
            elif s.kind == "host":
                broad = broad_host(s)
                if broad:
                    host, reason = broad
                    severity, code = "high", "broad-cdn"
                    detail = host if s.host == host else f"{host} and other subdomains"
                    message = f"{v} in {gov} can load scripts from {detail}; {host} {reason}."
                    fix = "Self-host the needed library, or allow a specific script with an integrity hash or nonce."
                    if s.path and s.path != "/":
                        severity = "medium"
                elif s.host.startswith("*."):
                    labels = s.host[2:].rstrip(".").split(".")
                    if len(labels) == 1:
                        severity, code = "high", "wildcard-script"
                        message = f"{v} trusts every subdomain of an entire top-level domain."
                        fix = "List the specific hosts that serve your scripts."
                    else:
                        severity, code = "low", "subdomain-wildcard"
                        message = f"{v} trusts all subdomains, including any that may host untrusted content."
                        fix = "List individual subdomains if possible."
                if s.scheme == "http":
                    add(
                        "info" if strict else "medium",
                        "insecure-script-source", gov,
                        f"{v} explicitly allows scripts over unencrypted HTTP.",
                        "Change the source to https://.", v,
                    )
            if code:
                if strict:
                    severity = "info"
                    message += " Modern browsers ignore this allowlist entry because 'strict-dynamic' is present."
                add(severity, code, gov, message, fix, v)
            if s.kind == "host" and s.port == "*" and not strict:
                add("low", "wildcard-port", gov,
                    f"{v} allows scripts on every port of the host.",
                    "Specify the port, or omit it to allow only the default port.", v)

    # unsafe-eval applies to script-src (or default-src), not the -elem/-attr split.
    eval_gov, eval_values = policy.effective("script-src")
    if eval_gov and has_keyword(eval_values, "unsafe-eval"):
        v = next(v for v in eval_values if v.lower() == "'unsafe-eval'")
        add("medium", "unsafe-eval", eval_gov,
            f"{eval_gov} allows eval() and similar string-to-code execution.",
            "Remove 'unsafe-eval'. Use 'wasm-unsafe-eval' if only WebAssembly needs it.", v)

    for target in ("style-src-elem", "style-src-attr"):
        gov, values = policy.effective(target)
        if gov is None:
            continue
        if inline_state(target, values) == "all":
            add("low", "unsafe-inline-style", gov,
                f"{gov} allows arbitrary inline styles, which can be used for limited UI manipulation and data leaks.",
                "Use style nonces or hashes, or move styles into external files.",
                next(v for v in values if v.lower() == "'unsafe-inline'"))
    checked = set(script_governors)
    for target in ("style-src-elem", "img-src", "connect-src", "font-src",
                   "frame-src", "worker-src", "media-src", "base-uri", "form-action"):
        gov, values = policy.effective(target)
        if gov is None or gov in checked:
            continue
        checked.add(gov)
        for v in values:
            s = parse_source(v)
            if v == "*" or (s.kind == "host" and s.host == "*") or (
                s.kind == "scheme" and s.scheme in ("http", "https", "ws", "wss")
            ):
                severity = "high" if gov == "base-uri" else (
                    "low" if gov == "img-src" else "medium"
                )
                if gov == "default-src":
                    severity = "medium"
                add(severity, "broad-source", gov,
                    f"{gov} allows a broad set of sources through {v}.",
                    "List only the origins this page needs.", v)
            elif s.kind == "host" and s.scheme == "http":
                add("low", "insecure-source", gov,
                    f"{v} in {gov} permits unencrypted HTTP.",
                    "Change the source to https://.", v)

    obj_gov, obj = policy.effective("object-src")
    if obj_gov is None:
        add("high", "missing-object-src", "object-src",
            "object-src is missing and there is no fallback, so plugins and embedded objects are unrestricted.",
            "Add object-src 'none'.")
    elif obj and not (len(obj) == 1 and obj[0].lower() == "'none'"):
        broad = any(
            v == "*" or parse_source(v).kind in ("scheme", "host")
            for v in obj
        )
        if obj_gov != "object-src":
            add("medium" if broad else "low", "missing-object-src", "object-src",
                f"object-src is not explicit; objects fall back to {obj_gov}.",
                "Add object-src 'none'.")
        else:
            add("medium" if broad else "low", "object-src-allowed", "object-src",
                "object-src still permits embedded objects.",
                "Use object-src 'none' unless the site depends on plugins.")

    if "base-uri" not in d:
        add("medium", "missing-base-uri", "base-uri",
            "base-uri is missing; an injected <base> element could redirect relative URLs.",
            "Add base-uri 'self' or base-uri 'none'.")
    if "frame-ancestors" not in d:
        add("medium", "missing-frame-ancestors", "frame-ancestors",
            "frame-ancestors is missing, so this CSP does not prevent clickjacking.",
            "Add frame-ancestors 'none' or frame-ancestors 'self'.")
    if "form-action" not in d:
        add("low", "missing-form-action", "form-action",
            "form-action is missing; injected forms can submit data to other sites.",
            "Add form-action 'self'.")

    if "report-to" in d:
        if len(d["report-to"]) != 1:
            add("low", "invalid-report-to", "report-to",
                "report-to expects a single endpoint group name.",
                "Use one name and define it in a Reporting-Endpoints response header.")
    if "report-uri" in d:
        if "report-to" not in d:
            add("info", "deprecated-report-uri", "report-uri",
                "report-uri is deprecated in favor of report-to.",
                "Add report-to and a Reporting-Endpoints header; keep report-uri as a compatibility fallback.")
        for v in d["report-uri"]:
            if v.lower().startswith("http://"):
                add("low", "insecure-report-uri", "report-uri",
                    "Violation reports are sent over unencrypted HTTP.",
                    "Use an HTTPS reporting endpoint.", v)
    if not policy.reporting():
        add("info", "missing-reporting", None,
            "No violation reporting endpoint is configured.",
            "Add report-to <endpoint>, or report-uri /csp-reports, to collect violations.")

    if "sandbox" in d:
        flags = {v.lower() for v in d["sandbox"]}
        if {"allow-scripts", "allow-same-origin"} <= flags:
            add("low", "weak-sandbox", "sandbox",
                "The sandbox allows both scripts and same-origin access, which lets the page remove its own sandbox.",
                "Remove one of allow-scripts or allow-same-origin if the sandbox is needed.")
    for deprecated in ("block-all-mixed-content", "plugin-types", "prefetch-src", "navigate-to"):
        if deprecated in d:
            add("info", "deprecated-directive", deprecated,
                f"{deprecated} is deprecated.",
                "Remove it or replace it with the current directive.")

    if policy.report_only:
        add("medium", "report-only", None,
            "This policy is report-only and does not block anything.",
            "After reviewing the reports, deploy it as Content-Security-Policy.")

    findings.sort(key=lambda f: SEVERITIES.index(f.severity))
    score = _score(findings)
    return {
        "score": score,
        "grade": grade_for(score),
        "findings": [asdict(f) for f in findings],
    }


def lint(text):
    policies = parse(text) if isinstance(text, str) else list(text)
    if not policies:
        f = Finding("critical", "empty-policy", None,
                    "No Content-Security-Policy directives were found.",
                    "Start with default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'.")
        return {
            "score": 0, "grade": "F", "findings": [asdict(f)],
            "counts": {s: int(s == "critical") for s in SEVERITIES},
            "policies": [],
        }

    individual = [lint_policy(p, i + 1) for i, p in enumerate(policies)]
    findings = [f for result in individual for f in result["findings"]]
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["policy"]))

    enforced = [i for i, p in enumerate(policies) if not p.report_only]
    candidates = enforced or list(range(len(policies)))
    # Each enforced policy is an independent restriction. The strongest one
    # gives a useful lower bound on protection for the combined header set.
    best = max(candidates, key=lambda i: individual[i]["score"])
    score = individual[best]["score"]
    return {
        "score": score,
        "grade": grade_for(score),
        "findings": findings,
        "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES},
        "policies": [
            {"policy": i + 1, "score": r["score"], "grade": r["grade"],
             "report_only": policies[i].report_only}
            for i, r in enumerate(individual)
        ],
    }
