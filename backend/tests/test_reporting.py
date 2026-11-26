import csv
import io

from src.reporting.report_generator import ReportGenerator


def test_csv_is_escaped_and_formula_injection_safe() -> None:
    report = ReportGenerator().generate_csv_report(
        {
            "findings": [
                {
                    "title": '=HYPERLINK("https://evil.invalid")',
                    "severity": "high",
                    "cwe": "CWE-200",
                    "cvss_score": None,
                    "evidence": {
                        "url": "https://target.invalid",
                        "observed": "value, with comma",
                    },
                    "remediation": "Review this finding",
                }
            ]
        }
    )
    rows = list(csv.reader(io.StringIO(report)))

    assert rows[1][0].startswith("'=")
    assert rows[1][5] == "value, with comma"


def test_html_report_autoescapes_finding_data() -> None:
    html = ReportGenerator().generate_html_report(
        {
            "target": "<script>alert(1)</script>",
            "findings": [
                {
                    "title": "<img src=x onerror=alert(1)>",
                    "severity": "low",
                    "evidence": "<script>bad</script>",
                    "remediation": "<b>safe text</b>",
                }
            ],
        }
    )

    assert "<script>" not in html
    assert "&lt;script&gt;" in html
