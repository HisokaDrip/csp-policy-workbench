import pytest

from csp_policy_workbench.parser import parse, parse_source


def test_multiple_comma_separated_policies():
    policies = parse("default-src 'self', script-src 'none'; img-src *")
    assert [p.directives for p in policies] == [
        {"default-src": ["'self'"]},
        {"script-src": ["'none'"], "img-src": ["*"]},
    ]


def test_headers_and_multiline_formatting():
    policies = parse(
        "Content-Security-Policy: DEFAULT-SRC 'self';\n"
        "  script-src https://cdn.example.com\n"
        "Content-Security-Policy-Report-Only: img-src 'none'; report-to csp\n"
    )
    assert len(policies) == 2
    assert policies[0].directives == {
        "default-src": ["'self'"],
        "script-src": ["https://cdn.example.com"],
    }
    assert not policies[0].report_only
    assert policies[1].report_only
    assert policies[1].reporting() == {"directive": "report-to", "targets": ["csp"]}


def test_first_duplicate_wins():
    p = parse("script-src 'self'; SCRIPT-SRC *; img-src")[0]
    assert p.directives["script-src"] == ["'self'"]
    assert p.directives["img-src"] == []
    assert p.warnings[0]["code"] == "duplicate"


@pytest.mark.parametrize("policy, directive, expected", [
    ("default-src 'self'", "script-src-elem", "default-src"),
    ("default-src 'self'; script-src 'none'", "script-src-elem", "script-src"),
    ("default-src 'self'; script-src 'none'", "script-src-attr", "script-src"),
    ("script-src 'none'; script-src-attr 'self'", "script-src-attr", "script-src-attr"),
    ("default-src 'self'; style-src 'none'", "style-src-elem", "style-src"),
    ("default-src 'self'; style-src 'none'", "style-src-attr", "style-src"),
    ("default-src 'self'; child-src 'none'", "frame-src", "child-src"),
    ("default-src 'self'; script-src 'none'", "worker-src", "script-src"),
    ("child-src blob:; script-src 'none'", "worker-src", "child-src"),
    ("default-src 'self'", "frame-ancestors", None),
    ("default-src 'self'", "base-uri", None),
    ("default-src 'self'", "form-action", None),
    ("img-src 'self'", "connect-src", None),
])
def test_fallback_chain(policy, directive, expected):
    assert parse(policy)[0].effective(directive)[0] == expected


def test_source_classification():
    host = parse_source("HTTPS://*.Example.COM:8443/assets/")
    assert (host.kind, host.scheme, host.host, host.port, host.path) == (
        "host", "https", "*.example.com", "8443", "/assets/"
    )
    assert parse_source("data:").kind == "scheme"
    assert parse_source("'nonce-AbC+/_=='").value == "AbC+/_=="
    assert parse_source("'sha256-abc'").kind == "hash"
    assert parse_source("'SELF'").value == "self"
    assert parse_source("'unknown'").kind == "invalid"
    assert parse_source("self").kind == "host"


def test_nonce_value_is_case_sensitive():
    assert parse_source("'nonce-AbCd'").value == "AbCd"


def test_reporting_priority():
    assert parse("report-uri /one /two")[0].reporting()["targets"] == ["/one", "/two"]
    p = parse("report-uri /one; report-to endpoint")[0]
    assert p.to_dict()["reporting"] == {"directive": "report-to", "targets": ["endpoint"]}
    assert parse("default-src 'none'")[0].reporting() is None


def test_inline_state_and_serialization():
    p = parse("default-src 'unsafe-inline'; script-src 'unsafe-inline' 'nonce-abc'")[0]
    data = p.to_dict()
    assert data["directives"][0]["inline"] == "all"
    assert data["directives"][1]["inline"] == "overridden"
    assert parse(p.serialize())[0].directives == p.directives


def test_empty_and_non_ascii_input():
    assert parse(" ;; , ") == []
    p = parse("script-src https://bücher.example; img-src 'self'")[0]
    assert list(p.directives) == ["img-src"]
    assert p.warnings[0]["code"] == "non-ascii"
    with pytest.raises(ValueError):
        parse(None)
