import csv
import io
from typing import Any
from xml.sax.saxutils import escape

from jinja2 import Environment, select_autoescape
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from src.reporting.compliance_reports import map_to_compliance

_HTML = Environment(autoescape=select_autoescape(default=True)).from_string(
    """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Scan report</title></head>
<body><h1>Scan report: {{ target }}</h1><p>Risk score: {{ risk_score }}</p>
<h2>Findings</h2><ul>{% for finding in findings %}
<li><strong>{{ finding.title }}</strong> ({{ finding.severity }})
<p>{{ finding.evidence }}</p><p>{{ finding.remediation }}</p></li>
{% endfor %}</ul></body></html>"""
)


class ReportGenerator:
    def generate_json_report(self, scan_output: dict[str, Any]) -> dict[str, Any]:
        findings = scan_output.get("findings", [])
        return {
            "executive_summary": {
                "target": scan_output.get("target"),
                "risk_score": scan_output.get("risk_score"),
                "risk_flag": scan_output.get("risk_flag"),
            },
            "technical_details": scan_output,
            "compliance": map_to_compliance(len(findings)),
        }

    def generate_html_report(self, scan_output: dict[str, Any]) -> str:
        return _HTML.render(
            target=scan_output.get("target", ""),
            risk_score=scan_output.get("risk_score", "pending"),
            findings=scan_output.get("findings", []),
        )

    def generate_csv_report(self, scan_output: dict[str, Any]) -> str:
        output = io.StringIO(newline="")
        writer = csv.writer(output, lineterminator="\r\n")
        writer.writerow(["title", "severity", "cwe", "cvss", "url", "evidence", "remediation"])
        for finding in scan_output.get("findings", []):
            evidence = finding.get("evidence", {})
            writer.writerow(
                [
                    _safe_csv_cell(finding.get("title", "")),
                    _safe_csv_cell(finding.get("severity", "")),
                    _safe_csv_cell(finding.get("cwe", "")),
                    _safe_csv_cell(finding.get("cvss_score", "")),
                    _safe_csv_cell(evidence.get("url", "")),
                    _safe_csv_cell(evidence.get("observed", "")),
                    _safe_csv_cell(finding.get("remediation", "")),
                ]
            )
        return output.getvalue()

    def generate_pdf_report(self, scan_output: dict[str, Any]) -> bytes:
        output = io.BytesIO()
        document = SimpleDocTemplate(output, pagesize=letter)
        styles = getSampleStyleSheet()
        content = [
            Paragraph(
                f"Scan report: {escape(str(scan_output.get('target', '')))}", styles["Title"]
            ),
            Paragraph(
                f"Risk score: {escape(str(scan_output.get('risk_score', 'pending')))}",
                styles["BodyText"],
            ),
            Spacer(1, 12),
        ]
        for finding in scan_output.get("findings", []):
            title = escape(str(finding.get("title", "")))
            severity = escape(str(finding.get("severity", "")))
            evidence = escape(str(finding.get("evidence", "")))
            remediation = escape(str(finding.get("remediation", "")))
            content.append(
                Paragraph(
                    f"<b>{title}</b> ({severity})<br/>{evidence}<br/>Remediation: {remediation}",
                    styles["BodyText"],
                )
            )
            content.append(Spacer(1, 8))
        document.build(content)
        return output.getvalue()


def _safe_csv_cell(value: object) -> str:
    text = str(value)
    if text.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return "'" + text
    return text
