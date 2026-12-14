import json
from collections import Counter

import pytest

from triage.prioritize import (
    MOCK_INPUT_FILE,
    TRIVY_JSON_FILE,
    classify_score,
    evaluate_vulnerability,
    extract_cvss,
    load_mock_vulnerabilities,
    parse_trivy_report,
    generate_markdown_report,
    sort_results,
)


@pytest.mark.parametrize(
    "score, expected",
    [
        (0, "P4"),
        (1, "P4"),
        (2, "P3"),
        (5, "P3"),
        (6, "P2"),
        (11, "P2"),
        (12, "P1"),
        (17, "P1"),
        (18, "P0"),
        (27, "P0"),
    ],
)
def test_priority_boundaries(score, expected):
    assert classify_score(score)[0] == expected


@pytest.mark.parametrize(
    "score",
    [-1, 28],
)
def test_invalid_scores(score):
    with pytest.raises(ValueError):
        classify_score(score)


def sample_vulnerability():
    return {
        "cve_id": "TEST-CVE",
        "package": "example",
        "installed_version": "1.0",
        "asset_name": "payflow",
        "asset_context": "INTERNET_FACING_CRITICAL",
        "severity": "CRITICAL",
        "cvss_score": 9.8,
        "exploitability": "CISA_KEV_EXPLOITED",
    }


def test_critical_exploited():
    result = evaluate_vulnerability(
        sample_vulnerability()
    )

    assert result["score"] == 27
    assert result["priority"] == "P0"


def test_critical_unreachable():
    vuln = sample_vulnerability()
    vuln["exploitability"] = "UNREACHABLE"

    result = evaluate_vulnerability(vuln)

    assert result["score"] == 0
    assert result["priority"] == "P4"


def test_high_exploited():
    vuln = sample_vulnerability()
    vuln["severity"] = "HIGH"

    result = evaluate_vulnerability(vuln)

    assert result["score"] == 18
    assert result["priority"] == "P0"


def test_unknown_exploitability():
    vuln = sample_vulnerability()
    vuln["exploitability"] = "UNKNOWN"

    with pytest.raises(KeyError):
        evaluate_vulnerability(vuln)


def test_cvss_source_selection():
    vuln = {
        "SeveritySource": "ghsa",
        "CVSS": {
            "ghsa": {"V3Score": 5.4},
            "nvd": {"V3Score": 6.1},
        },
    }

    assert extract_cvss(vuln) == (5.4, "ghsa")


def test_mock_distribution():
    results = [
        evaluate_vulnerability(v)
        for v in load_mock_vulnerabilities(
            MOCK_INPUT_FILE
        )
    ]

    assert len(results) == 12

    assert Counter(
        r["priority"] for r in results
    ) == {
        "P0": 2,
        "P1": 2,
        "P2": 2,
        "P3": 3,
        "P4": 3,
    }


def test_trivy_distribution(tmp_path):
    results = [
        evaluate_vulnerability(v)
        for v in parse_trivy_report(
            TRIVY_JSON_FILE,
            tmp_path / "missing.sarif"
        )
    ]

    assert len(results) == 28

    assert Counter(
        r["priority"] for r in results
    ) == {
        "P2": 12,
        "P3": 16,
    }

    assert all(
        r["exploitability_assumed"]
        for r in results
    )


def test_sarif_fallback(tmp_path):

    sarif = tmp_path / "sample.sarif"

    sarif.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Trivy",
                    "rules": [{
                        "id": "TEST-CVE",
                        "properties": {
                            "security-severity": "8.5"
                        },
                    }],
                },
            },
            "results": [{
                "ruleId": "TEST-CVE",
                "level": "error",
            }],
        }],
    }))

    findings = parse_trivy_report(
        tmp_path / "missing.json",
        sarif
    )

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"

    result = evaluate_vulnerability(findings[0])

    assert result["score"] == 6
    assert result["priority"] == "P2"


def test_missing_reports(tmp_path):

    with pytest.raises(FileNotFoundError):
        parse_trivy_report(
            tmp_path / "missing.json",
            tmp_path / "missing.sarif"
        )


def test_sorting():
    high = sample_vulnerability()

    low = sample_vulnerability()
    low["exploitability"] = "UNREACHABLE"

    results = sort_results([
        evaluate_vulnerability(low),
        evaluate_vulnerability(high),
    ])

    assert results[0]["priority"] == "P0"
    assert results[1]["priority"] == "P4"


def test_markdown_report(tmp_path):

    result = evaluate_vulnerability(
        sample_vulnerability()
    )

    output = tmp_path / "report.md"

    generate_markdown_report(
        [result], [result], output
    )

    report = output.read_text()

    assert "Synthese comparative" in report
    assert "Classement - jeu Mock" in report
    assert "Classement - rapport Trivy" in report
    assert "TEST-CVE" in report
