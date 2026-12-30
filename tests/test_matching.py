import pytest

from csp_policy_workbench.matching import content_hash, evaluate


@pytest.mark.parametrize("source, url, allowed", [
    ("'self'", "https://example.com/app.js", True),
    ("'self'", "/app.js", True),
    ("'self'", "https://example.com:8443/app.js", False),
    ("'self'", "https://sub.example.com/app.js", False),
    ("'self'", "http://example.com/app.js", False),
    ("'self'", "wss://example.com/socket", True),
    ("'self'", "blob:https://example.com/123", False),
    ("https://cdn.example.com", "https://cdn.example.com/a.js", True),
    ("https://cdn.example.com", "https://cdn.example.com:443/a.js", True),
    ("https://cdn.example.com:443", "https://cdn.example.com/a.js", True),
    ("https://cdn.example.com", "https://cdn.example.com:444/a.js", False),
    ("cdn.example.com:8443", "https://cdn.example.com:8443/a.js", True),
    ("cdn.example.com:*", "https://cdn.example.com:9000/a.js", True),
    ("cdn.example.com", "http://cdn.example.com/a.js", False),
    ("http://cdn.example.com", "https://cdn.example.com/a.js", True),
    ("http://cdn.example.com", "http://cdn.example.com/a.js", True),
    ("*.example.net", "https://a.b.example.net/a.js", True),
    ("*.example.net", "https://example.net/a.js", False),
    ("*.example.net", "https://badexample.net/a.js", False),
    ("CDN.EXAMPLE.NET", "https://cdn.example.net/a.js", True),
    ("https://cdn.example.net/lib/", "https://cdn.example.net/lib/a.js", True),
    ("https://cdn.example.net/lib/", "https://cdn.example.net/lib", False),
    ("https://cdn.example.net/lib/a.js", "https://cdn.example.net/lib/a.js?v=1", True),
    ("https://cdn.example.net/lib/a.js", "https://cdn.example.net/lib/b.js", False),
    ("https://cdn.example.net/lib/a.js", "https://cdn.example.net/lib/%61.js", True),
    ("https://cdn.example.net/lib/", "https://cdn.example.net/lib/../private.js", False),
    ("https://cdn.example.net/Lib/", "https://cdn.example.net/lib/a.js", False),
    ("https:", "http://example.net/a", False),
    ("http:", "https://example.net/a", True),
    ("*", "https://anything.example/a", True),
    ("*", "data:text/plain,hello", False),
    ("*", "wss://example.com/socket", False),
    ("data:", "data:text/plain,hello", True),
    ("'none'", "https://example.com/a", False),
    ("'none' 'self'", "https://example.com/a", True),
    ("", "https://example.com/a", False),
])
def test_url_matching(source, url, allowed):
    result = evaluate(f"default-src {source}", url, "connect", "https://example.com")
    assert result["allowed"] is allowed
    assert result["directive"] == "default-src"
    if allowed:
        assert result["matched"] is not None


def test_self_allows_upgrade_from_http():
    policy = "connect-src 'self'"
    assert evaluate(policy, "https://example.com/x", "connect", "http://example.com")["allowed"]
    assert evaluate(policy, "ws://example.com/x", "connect", "http://example.com")["allowed"]
    assert not evaluate(policy, "https://example.com/x", "connect", "http://example.com:8080")["allowed"]
    assert evaluate(policy, "http://127.0.0.1:8000/x", "connect", "http://127.0.0.1:8000")["allowed"]


def test_redirect_ignores_path_restriction():
    policy = "script-src https://cdn.example.com/start.js"
    assert not evaluate(policy, "https://cdn.example.com/end.js")["allowed"]
    assert evaluate(policy, "https://cdn.example.com/end.js", redirected=True)["allowed"]


def test_inline_nonce_disables_unsafe_inline():
    policy = "script-src 'unsafe-inline' 'nonce-AbC123'"
    assert evaluate(policy, "", inline=True, content="run()", nonce="AbC123")["allowed"]
    blocked = evaluate(policy, "", inline=True, content="run()")
    assert not blocked["allowed"]
    assert "ignored" in blocked["reason"]
    assert not evaluate(policy, "", inline=True, content="run()", nonce="abc123")["allowed"]
    assert evaluate("style-src 'unsafe-inline'", "", "style", inline=True)["allowed"]


def test_inline_hashes_and_attributes():
    h = content_hash("run()")
    policy = f"script-src {h}"
    assert evaluate(policy, "", inline=True, content="run()")["matched"] == h
    assert not evaluate(policy, "", inline=True, content="other()")["allowed"]
    assert not evaluate(policy, "", "script-attr", content="run()")["allowed"]
    policy = f"script-src-attr 'unsafe-hashes' {h}"
    assert evaluate(policy, "", "script-attr", content="run()")["allowed"]


def test_strict_dynamic():
    policy = "script-src 'strict-dynamic' 'nonce-abc' https://cdn.example.com"
    url = "https://cdn.example.com/lib.js"
    assert not evaluate(policy, url)["allowed"]
    assert evaluate(policy, url, nonce="abc")["allowed"]
    dynamic = evaluate(policy, "https://other.example/lib.js", dynamic=True)
    assert dynamic["allowed"] and dynamic["matched"] == "'strict-dynamic'"
    # The script restriction does not apply to connections.
    assert evaluate(policy, url, "connect")["directive"] is None


def test_external_integrity():
    h = content_hash("script body")
    policy = f"script-src 'strict-dynamic' {h}"
    assert evaluate(policy, "https://cdn.example.com/a.js", integrity=h.strip("'"))["allowed"]
    assert not evaluate(policy, "https://cdn.example.com/a.js", integrity=content_hash("bad").strip("'"))["allowed"]


def test_multiple_policies_and_report_only():
    policy = "default-src *, script-src 'none'"
    result = evaluate(policy, "https://example.com/a.js")
    assert not result["allowed"]
    assert result["results"][0]["allowed"]
    assert result["results"][1]["policy"] == 2

    policy = "Content-Security-Policy-Report-Only: script-src 'none'"
    result = evaluate(policy, "https://example.com/a.js")
    assert result["allowed"]
    assert not result["results"][0]["allowed"]


def test_unrestricted_and_invalid_inputs():
    assert evaluate("img-src 'none'", "https://example.com/a.js")["allowed"]
    assert evaluate("", "https://example.com/a.js")["allowed"]
    with pytest.raises(ValueError):
        evaluate("default-src *", "https://example.com:bad/a")
    with pytest.raises(ValueError):
        evaluate("default-src *", "/a", "unknown")
    with pytest.raises(ValueError):
        evaluate("default-src *", "/a", origin="file:///tmp/a")
