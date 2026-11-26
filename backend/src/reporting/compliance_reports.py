def map_to_compliance(findings_count: int) -> dict[str, str]:
    return {
        "HIPAA": "review" if findings_count else "pass",
        "GDPR": "review" if findings_count else "pass",
        "PCI-DSS": "review" if findings_count else "pass",
        "ISO 27001": "review" if findings_count else "pass",
    }
