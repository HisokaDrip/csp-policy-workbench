import json
import re
from urllib.parse import urlsplit

from .diff import compare
from .lint import broad_host, lint
from .matching import matches, origin_string, parse_origin, make_url
from .parser import SOURCE_DIRECTIVES, Policy, parse, parse_source


def _key(name):
    return re.sub(r"[-_]", "", str(name)).lower()


def _load(data):
    if not isinstance(data, str):
        return data
    text = data.lstrip("\ufeff").strip()
    if not text:
        raise ValueError("Paste or upload at least one JSON violation report.")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        lines = [line for line in text.splitlines() if line.strip()]
        if len(lines) > 1:
            try:
                return [json.loads(line) for line in lines]
            except json.JSONDecodeError:
                pass
        raise ValueError(f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}") from exc


def parse_reports(data):
    """Normalize legacy csp-report and Reporting API payloads."""
    root = _load(data)
    reports = []
    warnings = []

    def visit(item):
        if isinstance(item, list):
            for child in item:
                visit(child)
            return
        if not isinstance(item, dict):
            raise ValueError("Each report must be a JSON object.")
        if "csp-report" in item:
            if not isinstance(item["csp-report"], dict):
                raise ValueError("The csp-report field must be an object.")
            normalize(item["csp-report"], "legacy")
            return
        if "reports" in item and isinstance(item["reports"], list):
            visit(item["reports"])
            return
        if "body" in item and "type" in item:
            if item["type"] != "csp-violation":
                warnings.append(f"Skipped a report of type {item.get('type')!r}.")
                return
            if not isinstance(item["body"], dict):
                raise ValueError("The Reporting API body must be an object.")
            body = dict(item["body"])
            if not body.get("documentURL") and not body.get("document_url") and item.get("url"):
                body["documentURL"] = item["url"]
            normalize(body, "reporting-api")
            return
        keys = {_key(k) for k in item}
        if keys & {"effectivedirective", "violateddirective", "blockeduri", "blockedurl"}:
            fmt = "legacy" if any("-" in k for k in item) else "reporting-api"
            normalize(item, fmt)
            return
        raise ValueError("Unrecognized report format; expected csp-report or a Reporting API csp-violation entry.")

    def normalize(body, fmt):
        b = {_key(k): v for k, v in body.items()}

        def get(*names):
            for n in names:
                value = b.get(n)
                if value is not None and value != "":
                    if not isinstance(value, str):
                        raise ValueError(f"Report field {n} must be a string.")
                    return value.strip()
            return ""

        directive = get("effectivedirective", "violateddirective")
        directive = directive.split()[0].lower() if directive else ""
        if not directive:
            raise ValueError("A report is missing its effective or violated directive.")
        reports.append({
            "format": fmt,
            "directive": directive,
            "blocked": get("blockeduri", "blockedurl"),
            "document": get("documenturi", "documenturl"),
            "original_policy": get("originalpolicy"),
            "sample": get("scriptsample", "sample"),
            "disposition": get("disposition") or "unknown",
        })

    visit(root)
    if not reports:
        raise ValueError("No CSP violation reports were found.")
    return reports, warnings


def _risky(directive, value):
    s = parse_source(value)
    lower = value.lower()
    if lower in ("'unsafe-inline'", "'unsafe-eval'"):
        return True
    if directive not in SOURCE_DIRECTIVES:
        return False
    if s.kind == "invalid":
        return True
    if value == "*" or (s.kind == "host" and s.host == "*"):
        return True
    if s.kind == "scheme":
        if s.scheme == "data" and directive in ("img-src",):
            return False
        return s.scheme in ("http", "https", "data", "blob", "ws", "wss", "javascript", "filesystem")
    if directive in ("default-src", "script-src", "script-src-elem", "script-src-attr"):
        if broad_host(s):
            return True
        if s.kind == "host" and (s.scheme == "http" or (s.host or "").startswith("*.")):
            return True
    return False


def _source_for(report, page):
    blocked = report["blocked"]
    directive = report["directive"]

    if blocked in ("", "inline", "eval", "wasm-eval", "trusted-types-policy", "trusted-types-sink"):
        if blocked == "inline":
            return None, "Inline content was not allowed automatically. Move it to an external file or add a nonce; browser report samples are truncated and cannot be used to compute a reliable hash."
        if blocked in ("eval", "wasm-eval"):
            return None, "Dynamic code evaluation was left disabled. Review the calling code before adding an exception."
        if blocked.startswith("trusted-types"):
            return None, "Trusted Types violations need a review of the trusted-types directives."
        return None, "The report does not identify a blocked resource."

    bare = blocked.rstrip(":")
    scheme_only = None
    if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9+.-]*", blocked) and "://" not in blocked:
        scheme_only = blocked.lower()
    elif blocked.endswith(":") and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9+.-]*:", blocked):
        scheme_only = bare.lower()

    if scheme_only is None:
        try:
            scheme = urlsplit(blocked).scheme.lower()
        except ValueError:
            return None, f"Could not parse blocked resource {blocked!r}."
        if scheme not in ("http", "https", "ws", "wss"):
            scheme_only = scheme or None

    if scheme_only:
        if scheme_only == "data" and directive in ("img-src", "font-src"):
            return "data:", f"Included data: for {directive}; check that embedded data is expected."
        if scheme_only == "blob" and directive in ("worker-src", "media-src", "img-src"):
            return "blob:", f"Included blob: for {directive}; check that blob URLs are expected."
        return None, f"Did not allow the broad {scheme_only}: scheme for {directive}; review this resource manually."

    if directive == "object-src":
        return None, "Object embedding was left disabled. Enable object-src only if the application requires plugins."

    try:
        url = make_url(blocked)
    except ValueError:
        return None, f"Could not turn {blocked!r} into a CSP source."

    if page and matches("'self'", url, page):
        return "'self'", None

    origin = origin_string(url)
    note = None
    source = origin
    if directive in ("script-src", "script-src-elem", "script-src-attr", "worker-src"):
        if url.path and url.path != "/":
            # Prefer the exact file when the browser included its path.
            source = origin + url.path

    parsed = parse_source(source)
    if parsed.kind != "host":
        return None, f"{origin} cannot be represented as a CSP host source; review it manually."
    if url.scheme in ("http", "ws"):
        note = f"{source} uses an unencrypted connection; migrate the resource to HTTPS or WSS."
    broad = broad_host(parsed)
    if broad and directive.startswith("script-src"):
        note = f"{source} can serve third-party scripts. Consider self-hosting the file or using an integrity hash."
    return source, note


def suggest(data, base_policy=None, mode="observed"):
    if mode not in ("observed", "merge"):
        raise ValueError("Suggestion mode must be 'observed' or 'merge'.")
    reports, warnings = parse_reports(data)

    def warn(message):
        if message not in warnings:
            warnings.append(message)

    original = base_policy.strip() if isinstance(base_policy, str) else ""
    if not original:
        originals = list(dict.fromkeys(r["original_policy"] for r in reports if r["original_policy"]))
        if originals:
            original = originals[0]
        if len(originals) > 1:
            warn("The reports refer to different original policies; the first one was used as the comparison baseline.")

    originals_parsed = parse(original) if original else []
    baseline = originals_parsed[0] if originals_parsed else Policy()
    if len(originals_parsed) > 1:
        warn("Multiple baseline policies were supplied; only the first was used for the merged suggestion.")

    if mode == "merge":
        directives = {}
        for name, values in baseline.directives.items():
            kept = [v for v in values if not _risky(name, v)]
            removed = [v for v in values if _risky(name, v)]
            if removed:
                warn(f"Removed broad or unsafe sources from {name}: {' '.join(removed)}")
            directives[name] = kept
        if not directives:
            directives = {"default-src": ["'self'"]}
    else:
        directives = {"default-src": ["'self'"]}
        for name in ("report-uri", "report-to", "upgrade-insecure-requests",
                     "require-trusted-types-for", "trusted-types"):
            if name in baseline.directives:
                directives[name] = list(baseline.directives[name])

    for name, value in (
        ("object-src", "'none'"),
        ("base-uri", "'self'"),
        ("frame-ancestors", "'none'"),
        ("form-action", "'self'"),
    ):
        if name not in directives or not directives[name]:
            directives[name] = [value]

    if mode == "observed":
        # Preserve an explicit, restrictive framing policy from the original.
        old_frames = baseline.directives.get("frame-ancestors")
        if old_frames and all(v.lower() in ("'none'", "'self'") for v in old_frames):
            directives["frame-ancestors"] = list(old_frames)

    generated = Policy(directives=directives)
    groups = {}

    for report in reports:
        directive = report["directive"]
        group = groups.setdefault(directive, {
            "directive": directive,
            "count": 0,
            "entries": [],
        })
        group["count"] += 1

        page = None
        if report["document"]:
            try:
                page = parse_origin(report["document"])
            except ValueError:
                warn("Some reports have an invalid document URL; same-origin detection was skipped for those reports.")

        target = {
            "script-src-elem": "script-src",
            "style-src-elem": "style-src",
        }.get(directive, directive)

        if directive not in SOURCE_DIRECTIVES:
            source, note = None, f"No automatic suggestion for {directive}."
        else:
            source, note = _source_for(report, page)

        if note:
            warn(note)

        if source:
            # Map additional element reports onto a directive already chosen
            # by the caller, so an existing narrower directive stays effective.
            if mode == "merge":
                if directive in generated.directives:
                    target = directive
                elif target not in generated.directives:
                    governing, _ = generated.effective(directive)
                    if governing and governing != "default-src":
                        target = governing

            if target not in generated.directives:
                governing, inherited = generated.effective(target)
                if mode == "merge" and governing:
                    generated.directives[target] = list(inherited)
                elif target in ("frame-ancestors", "base-uri", "form-action"):
                    generated.directives[target] = []
                else:
                    generated.directives[target] = ["'self'"]

            values = generated.directives[target]
            values = [v for v in values if v.lower() != "'none'"]
            if source == "'self'":
                values.insert(0, source) if source not in values else None
            elif source not in values:
                values.append(source)
            generated.directives[target] = list(dict.fromkeys(values))

            if directive == "frame-ancestors" and source != "'self'":
                warn(f"Added {source} to frame-ancestors; confirm that this site is allowed to embed your page.")

        existing = next(
            (e for e in group["entries"]
             if e["blocked"] == report["blocked"] and e["source"] == source),
            None,
        )
        if existing:
            existing["count"] += 1
        else:
            group["entries"].append({
                "blocked": report["blocked"],
                "source": source,
                "count": 1,
                "note": note,
                "target": target,
            })

    for name, values in generated.directives.items():
        if name in SOURCE_DIRECTIVES and not values:
            generated.directives[name] = ["'none'"]

    # Keep reporting directives at the end for readability.
    reporting = {k: generated.directives.pop(k) for k in ("report-uri", "report-to")
                 if k in generated.directives}
    generated.directives.update(reporting)

    suggested = generated.serialize()
    before = baseline.serialize()
    if mode == "observed":
        warn("This policy was built only from reported resources. Resources that were already allowed will not appear in violation reports; review it in report-only mode before enforcing it.")

    return {
        "policy": suggested,
        "formatted": generated.serialize(multiline=True),
        "baseline": before,
        "mode": mode,
        "total": len(reports),
        "formats": sorted({r["format"] for r in reports}),
        "groups": list(groups.values()),
        "warnings": warnings,
        "lint": lint([generated]) if generated.directives else None,
        "diff": compare(before, suggested),
    }
