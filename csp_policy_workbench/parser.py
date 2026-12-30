import re
from dataclasses import dataclass, field

ASCII_WS = re.compile(r"[ \t\n\r\f]+")

FETCH_DIRECTIVES = {
    "default-src", "child-src", "connect-src", "font-src", "frame-src",
    "img-src", "manifest-src", "media-src", "object-src", "script-src",
    "script-src-elem", "script-src-attr", "style-src", "style-src-elem",
    "style-src-attr", "worker-src", "fenced-frame-src",
}
SOURCE_DIRECTIVES = FETCH_DIRECTIVES | {"base-uri", "form-action", "frame-ancestors"}
OTHER_DIRECTIVES = {
    "report-uri", "report-to", "sandbox", "upgrade-insecure-requests",
    "block-all-mixed-content", "require-trusted-types-for", "trusted-types",
    "plugin-types", "prefetch-src", "navigate-to", "webrtc",
}
KNOWN_DIRECTIVES = SOURCE_DIRECTIVES | OTHER_DIRECTIVES

KEYWORDS = {
    "'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'",
    "'unsafe-hashes'", "'report-sample'", "'unsafe-allow-redirects'",
    "'wasm-unsafe-eval'", "'trusted-types-eval'", "'report-sha256'",
    "'report-sha384'", "'report-sha512'", "'unsafe-webtransport-hashes'",
}

_BASE64 = r"[A-Za-z0-9+/_-]+={0,2}"
NONCE_RE = re.compile(rf"'nonce-({_BASE64})'", re.I | re.A)
HASH_RE = re.compile(rf"'(sha256|sha384|sha512)-({_BASE64})'", re.I | re.A)
SCHEME_RE = re.compile(r"([a-z][a-z0-9+.-]*):", re.I | re.A)
_LABEL = r"[A-Za-z0-9-]+"
HOST_RE = re.compile(
    rf"(?:(?P<scheme>[a-z][a-z0-9+.-]*)://)?"
    rf"(?P<host>\*|(?:\*\.)?{_LABEL}(?:\.{_LABEL})*\.?)"
    rf"(?::(?P<port>[0-9]+|\*))?"
    rf"(?P<path>/[^\s;,]*)?",
    re.I | re.A,
)
HEADER_RE = re.compile(
    r"^\s*(Content-Security-Policy(?:-Report-Only)?)\s*:\s*", re.I
)

FALLBACKS = {
    name: (name, "default-src")
    for name in FETCH_DIRECTIVES - {"default-src"}
}
FALLBACKS.update({
    "default-src": ("default-src",),
    "script-src-elem": ("script-src-elem", "script-src", "default-src"),
    "script-src-attr": ("script-src-attr", "script-src", "default-src"),
    "style-src-elem": ("style-src-elem", "style-src", "default-src"),
    "style-src-attr": ("style-src-attr", "style-src", "default-src"),
    "frame-src": ("frame-src", "child-src", "default-src"),
    "worker-src": ("worker-src", "child-src", "script-src", "default-src"),
    "fenced-frame-src": ("fenced-frame-src", "frame-src", "child-src", "default-src"),
})


def split_ws(text):
    text = text.strip(" \t\n\r\f")
    return ASCII_WS.split(text) if text else []


@dataclass(frozen=True)
class Source:
    raw: str
    kind: str
    value: str = ""
    scheme: str | None = None
    host: str | None = None
    port: str | None = None
    path: str = ""
    algorithm: str | None = None

    def to_dict(self):
        return {"raw": self.raw, "kind": self.kind}


def parse_source(token):
    lower = token.lower()
    if lower in KEYWORDS:
        return Source(token, "keyword", value=lower.strip("'"))
    m = NONCE_RE.fullmatch(token)
    if m:
        return Source(token, "nonce", value=m.group(1))
    m = HASH_RE.fullmatch(token)
    if m:
        return Source(token, "hash", value=m.group(2), algorithm=m.group(1).lower())
    m = SCHEME_RE.fullmatch(token)
    if m:
        return Source(token, "scheme", scheme=m.group(1).lower())
    m = HOST_RE.fullmatch(token)
    if m:
        return Source(
            token, "host",
            scheme=m.group("scheme").lower() if m.group("scheme") else None,
            host=m.group("host").lower(),
            port=m.group("port"),
            path=m.group("path") or "",
        )
    return Source(token, "invalid")


@dataclass
class Policy:
    directives: dict[str, list[str]] = field(default_factory=dict)
    warnings: list[dict] = field(default_factory=list)
    report_only: bool = False

    def effective(self, directive):
        chain = FALLBACKS.get(directive, (directive,))
        for name in chain:
            if name in self.directives:
                return name, list(self.directives[name])
        return None, None

    def serialize(self, multiline=False):
        parts = [
            " ".join([name, *values]) if values else name
            for name, values in self.directives.items()
        ]
        return (";\n" if multiline else "; ").join(parts)

    def __str__(self):
        return self.serialize()

    def reporting(self):
        if "report-to" in self.directives and self.directives["report-to"]:
            return {
                "directive": "report-to",
                "targets": list(self.directives["report-to"][:1]),
            }
        if "report-uri" in self.directives and self.directives["report-uri"]:
            return {
                "directive": "report-uri",
                "targets": list(self.directives["report-uri"]),
            }
        return None

    def to_dict(self):
        directives = []
        for name, values in self.directives.items():
            item = {
                "name": name,
                "values": list(values),
                "known": name in KNOWN_DIRECTIVES,
                "sources": [],
                "inline": inline_state(name, values),
            }
            if name in SOURCE_DIRECTIVES:
                item["sources"] = [parse_source(v).to_dict() for v in values]
            directives.append(item)
        effective = []
        for name in ["script-src-elem", "script-src-attr", "style-src-elem",
                     "style-src-attr", "img-src", "connect-src", "font-src",
                     "frame-src", "worker-src", "media-src", "object-src",
                     "manifest-src", "base-uri", "form-action", "frame-ancestors"]:
            found, _ = self.effective(name)
            effective.append({
                "directive": name,
                "governing": found,
                "chain": list(FALLBACKS.get(name, (name,))),
            })
        return {
            "serialized": self.serialize(),
            "report_only": self.report_only,
            "directives": directives,
            "effective": effective,
            "reporting": self.reporting(),
            "warnings": self.warnings,
        }


def inline_state(directive, values):
    """Describe how a directive treats inline scripts or styles."""
    if directive not in {"default-src", "script-src", "script-src-elem",
                         "script-src-attr", "style-src", "style-src-elem",
                         "style-src-attr"}:
        return None
    parsed = [parse_source(v) for v in values]
    unsafe = any(p.kind == "keyword" and p.value == "unsafe-inline" for p in parsed)
    tokens = any(p.kind in ("nonce", "hash") for p in parsed)
    strict = any(p.kind == "keyword" and p.value == "strict-dynamic" for p in parsed)
    script = directive.startswith("script-src") or directive == "default-src"
    if unsafe and not tokens and not (strict and script):
        return "all"
    if unsafe:
        return "overridden"
    if tokens:
        return "restricted"
    return "blocked"


def has_keyword(values, keyword):
    target = "'" + keyword + "'"
    return any(v.lower() == target for v in (values or []))


def _parse_one(text, report_only=False):
    policy = Policy(report_only=report_only)
    for part in text.split(";"):
        part = part.strip(" \t\n\r\f")
        if not part:
            continue
        if not part.isascii():
            policy.warnings.append({
                "code": "non-ascii",
                "directive": split_ws(part)[0][:80] if split_ws(part) else "",
                "message": "Ignored a directive containing non-ASCII characters; use Punycode for international domains.",
            })
            continue
        tokens = split_ws(part)
        name, values = tokens[0].lower(), tokens[1:]
        if name in policy.directives:
            policy.warnings.append({
                "code": "duplicate",
                "directive": name,
                "message": f"Ignored duplicate {name}; browsers use the first occurrence.",
            })
            continue
        policy.directives[name] = list(dict.fromkeys(values))
    return policy


def parse(text):
    """Parse a CSP, comma-separated policies, or pasted response headers.

    Line breaks are treated as whitespace unless a line starts a new header.
    """
    if not isinstance(text, str):
        raise ValueError("Policy must be a string.")
    blocks = []
    for line in text.splitlines():
        m = HEADER_RE.match(line)
        if m:
            blocks.append([line[m.end():], m.group(1).lower().endswith("-report-only")])
        elif blocks:
            blocks[-1][0] += "\n" + line
        else:
            blocks.append([line, False])

    policies = []
    for block, report_only in blocks:
        for chunk in block.split(","):
            policy = _parse_one(chunk, report_only)
            if policy.directives or policy.warnings:
                policies.append(policy)
    return policies
