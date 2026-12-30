import json
from pathlib import Path

import pytest

from csp_policy_workbench.diff import compare
from csp_policy_workbench.parser import parse
from csp_policy_workbench.reports import parse_reports, suggest

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def load(name):
    return (EXAMPLES / name).read_text()


def changes(before, after):
    return {c["directive"]: c for c in compare(before, after)["policies"][0]["changes"]}


def test_single_legacy_report():
    report = json.loads(load("reports-legacy.json"))[0]
    reports, warnings = parse_reports(json.dumps(report))
    assert len(reports) == 1
    assert reports[0]["format"] == "legacy"
    assert not warnings


def test_legacy_reports_generate_grouped_policy():
    result = suggest(load("reports-legacy.json"))
    directives = parse(result["policy"])[0].directives
    assert result["total"] == 11
    assert directives["default-src"] == ["'self'"]
    assert directives["object-src"] == ["'none'"]
    assert "https://static.example.com/js/app.js" in directives["script-src"]
    assert "'self'" in directives["script-src"]
    assert directives["img-src"] == ["'self'", "https://images.example.net", "data:"]
    assert "'unsafe-inline'" not in result["policy"]
    assert "'unsafe-eval'" not in result["policy"]
    assert directives["report-uri"] == ["/csp-reports"]
    scripts = next(g for g in result["groups"] if g["directive"] == "script-src-elem")
    assert scripts["count"] == 5
    assert scripts["entries"][0]["count"] == 2


def test_reporting_api_and_mixed_ndjson():
    modern = json.loads(load("reports-reporting-api.json"))
    result = suggest(modern)
    assert result["formats"] == ["reporting-api"]
    d = parse(result["policy"])[0].directives
    assert d["connect-src"] == ["'self'", "wss://realtime.example.com"]
    assert d["frame-src"] == ["'self'", "https://www.youtube-nocookie.com"]

    legacy = json.loads(load("reports-legacy.json"))[0]
    lines = "\n".join(json.dumps(x) for x in [legacy, modern[0]])
    mixed = suggest(lines)
    assert mixed["formats"] == ["legacy", "reporting-api"]
    assert any("different original policies" in w for w in mixed["warnings"])


def test_skip_unrelated_reports_and_deprecated_directive_field():
    reports, warnings = parse_reports([
        {"type": "deprecation", "body": {}},
        {"csp-report": {
            "violated-directive": "img-src 'self'",
            "blocked-uri": "https://img.example.net",
            "document-uri": "https://example.com/",
        }},
    ])
    assert reports[0]["directive"] == "img-src"
    assert len(warnings) == 1


def test_merge_preserves_specific_sources_and_removes_broad_ones():
    base = "default-src 'self'; img-src https://kept.example.com *; script-src 'unsafe-eval' 'self'"
    result = suggest(load("reports-reporting-api.json"), base_policy=base, mode="merge")
    d = parse(result["policy"])[0].directives
    assert d["img-src"] == ["https://kept.example.com", "https://images.example.net"]
    assert "'unsafe-eval'" not in d["script-src"]


def test_script_data_and_objects_are_not_allowed():
    def report(blocked, directive):
        return {"csp-report": {"blocked-uri": blocked, "effective-directive": directive}}
    result = suggest([
        report("data", "script-src-elem"),
        report("https://plugins.example.com/a.swf", "object-src"),
        report("javascript:alert(1)", "script-src"),
    ])
    d = parse(result["policy"])[0].directives
    assert "script-src" not in d
    assert d["object-src"] == ["'none'"]


@pytest.mark.parametrize("payload", ["", "{", "[]", "42", '{"hello": 1}', '{"csp-report": []}'])
def test_invalid_reports(payload):
    with pytest.raises(ValueError):
        suggest(payload)


def test_diff_directive_changes():
    result = compare(
        "default-src 'self'; script-src 'self' 'unsafe-inline'; img-src data:",
        "default-src 'self'; script-src 'self' https://cdn.example.com; object-src 'none'",
    )
    c = {x["directive"]: x for x in result["policies"][0]["changes"]}
    assert c["default-src"]["status"] == "unchanged"
    assert c["script-src"]["removed"] == ["'unsafe-inline'"]
    assert c["script-src"]["added"] == ["https://cdn.example.com"]
    assert c["object-src"]["status"] == "added"
    assert c["img-src"]["status"] == "removed"
    assert not result["identical"]
    assert result["unified"][0] == "--- before"


def test_diff_ignores_order_within_directive():
    assert compare("script-src 'self' data:", "script-src data: 'self'")["identical"]


def test_diff_flags_new_unsafe_sources_and_policy_count():
    c = changes("default-src 'self'", "default-src 'self' 'unsafe-inline'")
    assert c["default-src"]["notes"]
    result = compare("default-src 'self'", "default-src 'self', img-src 'none'")
    assert len(result["policies"]) == 2
    assert result["policies"][1]["changes"][0]["status"] == "added"


def test_diff_reports_enforcement_change():
    result = compare(
        "Content-Security-Policy-Report-Only: default-src 'self'",
        "Content-Security-Policy: default-src 'self'",
    )
    assert not result["identical"]
    assert result["policies"][0]["disposition_changed"]
