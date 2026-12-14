#!/usr/bin/env python3
"""
PayFlow DevSecOps - Risk-based vulnerability triage.

Compare the enriched mock dataset with the initial
real Trivy SCA report using the P0-P4 risk matrix.
"""

import json
from pathlib import Path
from collections import Counter
from typing import Any, Dict, List


ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


def load_mock_vulnerabilities(
    path: Path
) -> List[Dict[str, Any]]:

    with path.open(encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, list):
        raise ValueError("Mock dataset must be a list")

    return data


def extract_cvss(vulnerability):
    """
    Prefer the source used by Trivy for severity.
    Otherwise prefer NVD, then another available V3 score.
    """

    scores = vulnerability.get("CVSS") or {}
    preferred = vulnerability.get("SeveritySource")

    sources = [preferred, "nvd", *sorted(scores)]

    for source in sources:
        score = scores.get(source, {}).get("V3Score")

        if isinstance(score, (int, float)):
            return float(score), source

    return None, "UNKNOWN"


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:

    normalized = []

    if trivy_json_path.is_file():

        data = json.loads(
            trivy_json_path.read_text(encoding="utf-8")
        )

        if "Results" not in data:
            raise ValueError("Invalid Trivy JSON report")

        for result in data["Results"] or []:

            for vuln in result.get("Vulnerabilities") or []:

                cvss, cvss_source = extract_cvss(vuln)

                normalized.append({
                    "cve_id": vuln["VulnerabilityID"],
                    "package": vuln["PkgName"],
                    "installed_version":
                        vuln.get("InstalledVersion", "UNKNOWN"),
                    "fixed_version":
                        vuln.get("FixedVersion") or "UNKNOWN",
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": vuln.get("Severity", "UNKNOWN"),
                    "cvss_score": cvss,
                    "cvss_source": cvss_source,
                    "exploitability": "NO_KNOWN_EXPLOIT",
                    "context_assumed": True,
                    "exploitability_assumed": True,
                    "target": result.get("Target", "UNKNOWN"),
                    "notes": (
                        "Provisional scoring: asset context "
                        "and exploitability require validation."
                    ),
                })

        return normalized

    if trivy_sarif_path.is_file():

        data = json.loads(
            trivy_sarif_path.read_text(encoding="utf-8")
        )

        for run in data.get("runs", []):

            rules = {
                rule["id"]: rule
                for rule in run.get("tool", {})
                .get("driver", {}).get("rules", [])
            }

            for result in run.get("results", []):

                rule_id = result["ruleId"]
                rule = rules.get(rule_id, {})
                properties = rule.get("properties", {})

                raw_score = properties.get(
                    "security-severity"
                )

                try:
                    cvss = float(raw_score)
                    if not 0 <= cvss <= 10:
                        cvss = None
                except (TypeError, ValueError):
                    cvss = None

                severity = str(
                    properties.get("severity", "")
                ).upper()

                tags = [
                    str(tag).upper()
                    for tag in properties.get("tags", [])
                ]

                if severity not in SEVERITY_SCORES:
                    severity = next(
                        (
                            tag for tag in tags
                            if tag in SEVERITY_SCORES
                        ),
                        "UNKNOWN"
                    )

                if severity == "UNKNOWN" and cvss is not None:

                    if cvss >= 9:
                        severity = "CRITICAL"
                    elif cvss >= 7:
                        severity = "HIGH"
                    elif cvss >= 4:
                        severity = "MEDIUM"
                    elif cvss > 0:
                        severity = "LOW"

                if severity == "UNKNOWN":
                    raise ValueError(
                        f"Cannot determine severity: {rule_id}"
                    )

                result_properties = result.get(
                    "properties", {}
                )

                normalized.append({
                    "cve_id": rule_id,
                    "package": result_properties.get(
                        "package", "UNKNOWN"
                    ),
                    "installed_version":
                        result_properties.get(
                            "installedVersion", "UNKNOWN"
                        ),
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": severity,
                    "cvss_score": cvss,
                    "cvss_source": "SARIF",
                    "exploitability": "NO_KNOWN_EXPLOIT",
                    "context_assumed": True,
                    "exploitability_assumed": True,
                    "notes": (
                        "SARIF input; missing package and "
                        "risk metadata require qualification."
                    ),
                })

        return normalized

    raise FileNotFoundError(
        "No initial Trivy JSON or SARIF report found"
    )


def classify_score(score):

    if not isinstance(score, int) or not 0 <= score <= 27:
        raise ValueError(f"Invalid risk score: {score}")

    if score >= 18:
        return "P0", "< 24 hours", "Immediate remediation"

    if score >= 12:
        return "P1", "7 days", "Urgent remediation"

    if score >= 6:
        return "P2", "30 days", "Planned remediation"

    if score >= 2:
        return "P3", "90 days", "Scheduled remediation"

    return "P4", "Closure after review", "Qualify or close"


def evaluate_vulnerability(
    vuln: Dict[str, Any]
) -> Dict[str, Any]:

    ctx_score = ASSET_CONTEXT_SCORES[
        vuln["asset_context"]
    ]

    sev_score = SEVERITY_SCORES[
        vuln["severity"]
    ]

    exp_score = EXPLOITABILITY_SCORES[
        vuln["exploitability"]
    ]

    score = ctx_score * sev_score * exp_score

    priority, sla, action = classify_score(score)

    if score == 0:
        action = (
            "Close only after validating "
            "unreachability evidence"
        )

    elif priority == "P4":
        action = (
            "Review low risk before closure "
            "or acceptance"
        )

    if vuln.get("exploitability_assumed"):
        action += "; validate exploitability"

    return {
        **vuln,
        "context_score": ctx_score,
        "severity_score": sev_score,
        "exploitability_score": exp_score,
        "score": score,
        "priority": priority,
        "sla": sla,
        "action": action,
    }


def sort_results(results):

    return sorted(
        results,
        key=lambda row: (
            row["score"],
            row.get("cvss_score") or 0
        ),
        reverse=True,
    )


def markdown_cell(value):

    if value is None:
        return "Unknown"

    return (
        str(value)
        .replace("|", r"\|")
        .replace("\n", " ")
        .replace("\r", " ")
    )


def ranking_table(results):

    headers = [
        "Rank", "CVE", "Package", "Version",
        "Asset", "Severity", "CVSS",
        "Context", "Exploitability",
        "Calculation", "Priority", "SLA",
        "Action", "Notes"
    ]

    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(
            ["---"] * len(headers)
        ) + " |",
    ]

    for rank, row in enumerate(results, 1):

        calculation = (
            f'{row["context_score"]} x '
            f'{row["severity_score"]} x '
            f'{row["exploitability_score"]} '
            f'= {row["score"]}'
        )

        values = [
            rank,
            row["cve_id"],
            row["package"],
            row["installed_version"],
            row["asset_name"],
            row["severity"],
            row.get("cvss_score"),
            row["asset_context"],
            row["exploitability"],
            calculation,
            row["priority"],
            row["sla"],
            row["action"],
            row.get("notes", ""),
        ]

        lines.append(
            "| " + " | ".join(
                markdown_cell(value)
                for value in values
            ) + " |"
        )

    return lines


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    output_path: Path,
) -> None:

    mock_results = sort_results(mock_results)
    trivy_results = sort_results(trivy_results)

    mock_counts = Counter(
        row["priority"] for row in mock_results
    )

    trivy_counts = Counter(
        row["priority"] for row in trivy_results
    )

    lines = [
        "# PayFlow - Priorisation des vulnerabilites P0-P4",
        "",
        "## 1. Synthese comparative",
        "",
        "Score = contexte x severite x exploitabilite.",
        "",
        "| Priorite | Score | SLA | Mock | Trivy |",
        "|---|---:|---|---:|---:|",
    ]

    matrix = [
        ("P0", "18-27", "< 24 heures"),
        ("P1", "12-17", "7 jours"),
        ("P2", "6-11", "30 jours"),
        ("P3", "2-5", "90 jours"),
        ("P4", "0-1", "Cloture apres qualification"),
    ]

    for priority, score, sla in matrix:

        lines.append(
            f"| {priority} | {score} | {sla} | "
            f"{mock_counts[priority]} | "
            f"{trivy_counts[priority]} |"
        )

    lines.extend([
        f"| Total | - | - | {len(mock_results)} | "
        f"{len(trivy_results)} |",
        "",
        "## 2. Classement - jeu Mock enrichi",
        "",
        "Les informations du scenario pedagogique "
        "sont conservees sans verification externe.",
        "",
        *ranking_table(mock_results),
        "",
        "## 3. Classement - rapport Trivy initial",
        "",
        "Le rapport correspond a l'etat vulnerable "
        "avant remediation C3.",
        "",
        *ranking_table(trivy_results),
        "",
        "## 4. Analyse des limites",
        "",
        "- Le jeu Mock contient des informations de "
        "criticite et d'exploitabilite enrichies.",
        "- Trivy fournit les informations techniques "
        "mais pas le contexte metier reel.",
        "- Le contexte INTERNET_FACING_CRITICAL est "
        "une hypothese de prudence pour PayFlow.",
        "- NO_KNOWN_EXPLOIT est la valeur provisoire "
        "prevue par le squelette du projet.",
        "- Cette valeur ne prouve pas l'absence "
        "d'exploitation publique ou active.",
        "- Les donnees KEV, EPSS et reachability "
        "necessitent un enrichissement complementaire.",
        "- L'absence d'import direct ne suffit pas "
        "pour prouver la non-atteignabilite.",
        "- Une priorite P4 exige une qualification "
        "avant cloture ou acceptation du risque.",
        "- Le CVSS est conserve pour le classement "
        "secondaire. La severite alimente le score.",
        "- Les scores CVSS Trivy privilegient la "
        "source de severite, puis NVD.",
        "",
        "## 5. Conclusion",
        "",
        "Le CVSS seul ne determine pas la priorite. "
        "Dans le scenario Mock, une vulnerabilite HIGH "
        "sur un actif critique avec exploitation active "
        "peut devenir P0. Une vulnerabilite CRITICAL "
        "non atteignable peut obtenir un score nul, "
        "sous reserve de validation de cette hypothese.",
        "",
        "L'absence de P0 dans le rapport Trivy "
        "non enrichi ne constitue pas une preuve "
        "d'absence de risque urgent.",
        "",
        "Les alertes Trivy de cette analyse sont "
        "historiques. Le scan realise apres C3 "
        "n'a detecte aucune vulnerabilite SCA.",
        "",
    ])

    output_path.write_text(
        "\n".join(lines),
        encoding="utf-8"
    )


def main() -> None:

    mock_results = sort_results([
        evaluate_vulnerability(vuln)
        for vuln in load_mock_vulnerabilities(
            MOCK_INPUT_FILE
        )
    ])

    trivy_results = sort_results([
        evaluate_vulnerability(vuln)
        for vuln in parse_trivy_report(
            TRIVY_JSON_FILE,
            TRIVY_SARIF_FILE
        )
    ])

    for label, results in [
        ("Mock", mock_results),
        ("Trivy", trivy_results),
    ]:

        counts = Counter(
            row["priority"] for row in results
        )

        print(f"\n[{label}] {len(results)} findings")

        for priority in ["P0", "P1", "P2", "P3", "P4"]:
            print(f"{priority}: {counts[priority]}")

    generate_markdown_report(
        mock_results,
        trivy_results,
        OUTPUT_REPORT
    )

    print(f"\nReport generated: {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
