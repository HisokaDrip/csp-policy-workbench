import base64
import hashlib
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import quote, unquote_to_bytes, urljoin, urlsplit

from .parser import Policy, Source, has_keyword, parse, parse_source

DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21}

RESOURCE_TYPES = {
    "script": "script-src-elem",
    "script-attr": "script-src-attr",
    "style": "style-src-elem",
    "style-attr": "style-src-attr",
    "img": "img-src",
    "connect": "connect-src",
    "font": "font-src",
    "frame": "frame-src",
    "worker": "worker-src",
    "media": "media-src",
    "object": "object-src",
    "manifest": "manifest-src",
    "base": "base-uri",
    "form": "form-action",
    "frame-ancestors": "frame-ancestors",
}


@dataclass(frozen=True)
class URL:
    href: str
    scheme: str
    host: str | None
    port: int | None
    path: str

    @property
    def effective_port(self):
        return self.port if self.port is not None else DEFAULT_PORTS.get(self.scheme)


def _normalize_dots(path):
    if not path:
        return path
    segments = path.split("/")
    out = []
    for i, seg in enumerate(segments):
        decoded = re.sub(r"%2e", ".", seg, flags=re.I)
        if decoded in (".", ".."):
            if decoded == ".." and len(out) > 1:
                out.pop()
            if i == len(segments) - 1:
                out.append("")
        else:
            out.append(seg)
    result = "/".join(out)
    return result if result.startswith("/") else "/" + result


def make_url(href):
    href = href.strip()
    if any(ord(c) < 32 or ord(c) == 127 for c in href):
        raise ValueError("URL contains control characters.")
    try:
        p = urlsplit(href)
        port = p.port
        host = p.hostname
    except ValueError as exc:
        raise ValueError(f"Invalid URL {href!r}: {exc}") from exc
    scheme = p.scheme.lower()
    if not scheme:
        raise ValueError(f"URL must have a scheme: {href!r}")
    if host is not None:
        if not host.isascii():
            try:
                host = host.encode("idna").decode("ascii")
            except UnicodeError as exc:
                raise ValueError(f"Invalid international domain in {href!r}") from exc
        host = host.lower()
    if scheme in DEFAULT_PORTS:
        if not host:
            raise ValueError(f"URL has no host: {href!r}")
        if port == DEFAULT_PORTS[scheme]:
            port = None
    path = p.path
    if scheme in DEFAULT_PORTS:
        path = _normalize_dots(path or "/")
        path = quote(path, safe="/%:@!$&'()*+,;=-._~[]")
    return URL(href, scheme, host or None, port, path)


def parse_origin(origin):
    url = make_url(origin or "https://example.com")
    if url.scheme not in ("http", "https"):
        raise ValueError("Page origin must be an http or https URL.")
    return url


def origin_string(url):
    host = url.host or ""
    if ":" in host:
        host = f"[{host}]"
    port = f":{url.port}" if url.port is not None else ""
    return f"{url.scheme}://{host}{port}"


def resolve(resource, origin):
    resource = resource.strip()
    if not resource:
        raise ValueError("Resource URL is empty.")
    base = parse_origin(origin)
    base_href = origin.strip() or origin_string(base)
    try:
        joined = urljoin(base_href, resource)
    except ValueError as exc:
        raise ValueError(f"Invalid URL {resource!r}: {exc}") from exc
    return make_url(joined)


def scheme_matches(pattern, scheme):
    pattern = pattern.lower()
    scheme = scheme.lower()
    if pattern == scheme:
        return True
    return scheme in {
        "http": {"https"},
        "ws": {"wss", "http", "https"},
        "wss": {"https"},
    }.get(pattern, set())


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _path_matches(pattern, path):
    if not pattern:
        return True
    if pattern == "/" and not path:
        return True
    a = pattern.split("/")
    b = path.split("/")
    if len(a) > len(b):
        return False
    if pattern.endswith("/"):
        a = a[:-1]
    elif len(a) != len(b):
        return False
    return all(
        unquote_to_bytes(x) == unquote_to_bytes(y)
        for x, y in zip(a, b)
    )


def matches(source: Source | str, url: URL, origin: URL, redirected=False):
    s = parse_source(source) if isinstance(source, str) else source
    if s.raw == "*":
        return url.scheme in ("http", "https") or url.scheme == origin.scheme
    if s.kind == "scheme":
        return scheme_matches(s.scheme, url.scheme)
    if s.kind == "keyword" and s.value == "self":
        if url.scheme == "blob" or not url.host:
            return False
        if (url.scheme, url.host, url.effective_port) == (
            origin.scheme, origin.host, origin.effective_port
        ):
            return True
        if url.host != origin.host:
            return False
        if url.port != origin.port:
            return False
        return url.scheme in ("https", "wss") or (
            origin.scheme == "http" and url.scheme in ("http", "ws")
        )
    if s.kind != "host":
        return False

    if s.scheme and not scheme_matches(s.scheme, url.scheme):
        return False
    if not s.scheme and not scheme_matches(origin.scheme, url.scheme):
        return False
    # CSP3 host-source matching applies to domains; literal IPs can still
    # match 'self', a scheme source, or the bare wildcard.
    if not url.host or is_ip(url.host):
        return False
    host = url.host.lower()
    if s.host == "*":
        pass
    elif s.host.startswith("*."):
        if not host.endswith(s.host[1:]):
            return False
    elif host != s.host:
        return False

    if s.port == "*":
        pass
    elif s.port is None:
        if url.port is not None:
            return False
    else:
        if int(s.port) != url.effective_port:
            return False

    if s.path and not redirected and not _path_matches(s.path, url.path):
        return False
    return True


def content_hash(content, algorithm="sha256"):
    digest = hashlib.new(algorithm, content.encode("utf-8")).digest()
    return f"'{algorithm}-{base64.b64encode(digest).decode('ascii')}'"


def _hash_equals(s, content):
    actual = content_hash(content, s.algorithm)
    expected = s.value.replace("-", "+").replace("_", "/")
    return actual == f"'{s.algorithm}-{expected}'"


def directive_for(resource_type):
    t = (resource_type or "script").lower()
    if t in RESOURCE_TYPES:
        return RESOURCE_TYPES[t]
    for alias, directive in RESOURCE_TYPES.items():
        if t == directive:
            return directive
    raise ValueError(
        f"Unknown resource type {resource_type!r}. Choose one of: {', '.join(RESOURCE_TYPES)}."
    )


def _check_one(policy: Policy, index, directive, url, origin, *, nonce,
               inline, content, dynamic, redirected):
    governing, values = policy.effective(directive)
    result = {
        "policy": index + 1,
        "report_only": policy.report_only,
        "directive": governing,
        "requested_directive": directive,
        "allowed": True,
        "matched": None,
        "reason": "",
    }
    if governing is None:
        result["reason"] = f"No directive restricts {directive}."
        return result

    parsed = [parse_source(v) for v in values]
    is_script = directive.startswith("script-src")
    is_style = directive.startswith("style-src")
    is_attr = directive.endswith("-attr")
    strict = is_script and has_keyword(values, "strict-dynamic")

    def allow(source, reason):
        result.update(allowed=True, matched=source.raw, reason=reason)
        return result

    def block(reason=None):
        result.update(
            allowed=False,
            reason=reason or f"No source in {governing} allows this resource.",
        )
        return result

    tokens = [s for s in parsed if s.kind in ("nonce", "hash")]

    if inline:
        if not (is_script or is_style):
            raise ValueError("Inline checks are only supported for scripts and styles.")
        unsafe = next((s for s in parsed if s.kind == "keyword" and s.value == "unsafe-inline"), None)
        if unsafe and not tokens and not strict:
            return allow(unsafe, "'unsafe-inline' allows inline content.")
        if nonce and not is_attr:
            for s in parsed:
                if s.kind == "nonce" and s.value == nonce:
                    return allow(s, "The inline element carries a matching nonce.")
        if content is not None and (
            not is_attr or has_keyword(values, "unsafe-hashes")
        ):
            for s in parsed:
                if s.kind == "hash" and _hash_equals(s, content):
                    return allow(s, "The inline content matches an allowed hash.")
        if unsafe and (tokens or strict):
            return block(
                "'unsafe-inline' is ignored because this directive uses nonces, hashes, or 'strict-dynamic'; "
                "the inline content did not match."
            )
        if is_attr and content is not None and not has_keyword(values, "unsafe-hashes"):
            return block("Inline attribute hashes require 'unsafe-hashes'.")
        return block(f"{governing} does not allow this inline content.")

    if is_script or directive == "style-src-elem":
        if nonce:
            for s in parsed:
                if s.kind == "nonce" and s.value == nonce:
                    return allow(s, "The element carries a matching nonce.")

    if strict:
        sd = next(s for s in parsed if s.kind == "keyword" and s.value == "strict-dynamic")
        if dynamic:
            return allow(sd, "'strict-dynamic' trusts scripts created by trusted scripts.")
        return block(
            "'strict-dynamic' ignores host and scheme allowlists; a parser-inserted script needs a matching nonce."
        )

    for s in parsed:
        if matches(s, url, origin, redirected=redirected):
            fallback = f" (fallback for {directive})" if governing != directive else ""
            return allow(s, f"Matched {s.raw} in {governing}{fallback}.")
    return block()


def evaluate(policy, resource, resource_type="script", origin="https://example.com",
             *, nonce=None, inline=False, content=None, integrity=None,
             dynamic=False, redirected=False):
    policies = parse(policy) if isinstance(policy, str) else list(policy)
    directive = directive_for(resource_type)
    is_attr = directive.endswith("-attr")
    if is_attr:
        inline = True
    origin = origin or "https://example.com"
    page = parse_origin(origin)
    url = None if inline else resolve(resource, origin)

    results = []
    for i, p in enumerate(policies):
        r = _check_one(
            p, i, directive, url, page,
            nonce=nonce, inline=inline, content=content,
            dynamic=dynamic, redirected=redirected,
        )
        if integrity and not inline and not r["allowed"] and r["directive"] and (
            directive in ("script-src-elem", "script-src")
        ):
            supplied = [parse_source(f"'{tok.split('?')[0]}'") for tok in integrity.split()]
            supplied = [s for s in supplied if s.kind == "hash"]
            allowed_hashes = [
                parse_source(v).raw for v in p.directives[r["directive"]]
                if parse_source(v).kind == "hash"
            ]
            normalized = {
                (parse_source(h).algorithm, parse_source(h).value.replace("-", "+").replace("_", "/"))
                for h in allowed_hashes
            }
            if supplied and all(
                (s.algorithm, s.value.replace("-", "+").replace("_", "/")) in normalized
                for s in supplied
            ):
                match = next(
                    h for h in allowed_hashes
                    if parse_source(h).algorithm == supplied[0].algorithm
                    and parse_source(h).value.replace("-", "+").replace("_", "/")
                    == supplied[0].value.replace("-", "+").replace("_", "/")
                )
                r.update(allowed=True, matched=match, reason="The script's integrity metadata matches an allowed hash.")
        results.append(r)

    blocked = [r for r in results if not r["allowed"] and not r["report_only"]]
    allowed = not blocked
    primary = blocked[0] if blocked else next(
        (r for r in results if not r["report_only"]), results[0] if results else None
    )
    return {
        "allowed": allowed,
        "resource": "inline" if inline else url.href,
        "type": resource_type,
        "origin": origin_string(page),
        "directive": primary["directive"] if primary else None,
        "matched": primary["matched"] if primary else None,
        "reason": primary["reason"] if primary else "No policy is in effect.",
        "results": results,
    }
