from pathlib import Path

from csp_policy_workbench.lint import lint

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
SAFE = ("default-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'; report-to csp")


def codes(policy):
    return {f["code"]: f for f in lint(policy)["findings"]}


def test_strict_example_gets_top_grade():
    result = lint((EXAMPLES / "strict-site.txt").read_text())
    assert result["grade"] == "A+"
    assert result["score"] == 100


def test_legacy_example_reports_major_issues():
    policy = (EXAMPLES / "legacy-site.txt").read_text()
    result = lint(policy)
    found = {f["code"] for f in result["findings"]}
    assert {"unsafe-inline", "unsafe-eval", "broad-cdn", "broad-source",
            "missing-object-src", "missing-base-uri", "missing-frame-ancestors"} <= found
    assert result["grade"] == "F"
    assert all(f["fix"] for f in result["findings"])


def test_unsafe_inline_ignored_with_nonce_or_hash():
    for token in ("'nonce-Tm9uY2VFeGFtcGxlMTIzNDU2Nzg5MA=='",
                  "'sha256-47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU='"):
        found = codes(SAFE + f"; script-src 'unsafe-inline' {token}")
        assert "unsafe-inline" not in found
        assert found["ignored-unsafe-inline"]["severity"] == "info"


def test_style_strict_dynamic_does_not_disable_inline_styles():
    found = codes(SAFE + "; style-src 'unsafe-inline' 'strict-dynamic'")
    assert "unsafe-inline-style" in found


def test_script_schemes_and_wildcards():
    result = lint(SAFE + "; script-src * http: data: http://static.example.com")
    found = {f["code"]: f for f in result["findings"]}
    assert found["wildcard-script"]["severity"] == "high"
    assert found["http-script"]["severity"] == "high"
    assert found["data-script"]["severity"] == "high"
    assert "insecure-script-source" in found


def test_cdn_specific_file_is_less_concerning():
    assert "broad-cdn" in codes(SAFE + "; script-src *.googleapis.com")
    assert "broad-cdn" not in codes(SAFE + "; script-src https://cdnjs.cloudflare.com/lib/a.js")
    assert "broad-cdn" not in codes(SAFE + "; script-src https://cdnjs.cloudflare.com.example.org")


def test_strict_dynamic_downgrades_ignored_allowlist():
    found = codes(SAFE + "; script-src 'nonce-Tm9uY2VFeGFtcGxlMTIzNDU2Nzg5MA==' 'strict-dynamic' https://cdn.jsdelivr.net")
    assert found["broad-cdn"]["severity"] == "info"


def test_default_src_inherited_script_risks():
    found = codes("default-src 'unsafe-inline'")
    assert found["unsafe-inline"]["directive"] == "default-src"


def test_missing_frame_and_base_directives_do_not_use_default():
    found = codes("default-src 'none'")
    assert "missing-base-uri" in found
    assert "missing-frame-ancestors" in found


def test_syntax_warnings():
    policy = SAFE.replace("default-src 'self'", "default-src self")
    found = codes(policy + "; script-srcx 'self'; default-src 'none'; script-src 'sha256-abc' 'bogus'")
    assert found["unquoted-keyword"]["fix"] == "Use 'self' with single quotes."
    assert {"unknown-directive", "duplicate", "invalid-hash", "invalid-source"} <= found.keys()


def test_empty_and_report_only():
    assert lint("")["grade"] == "F"
    found = codes("Content-Security-Policy-Report-Only: " + SAFE)
    assert "report-only" in found


def test_multiple_policy_scores():
    result = lint("default-src *, " + SAFE)
    assert len(result["policies"]) == 2
    assert result["score"] == 100
    assert {f["policy"] for f in result["findings"]} == {1}
