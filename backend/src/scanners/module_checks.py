def build_checks_for_module(
    module_code: str,
    module_tier: str,
    check_count: int,
    payloads: list[str],
    detection_patterns: list[str],
    exploitation_techniques: list[str],
    remediation_suggestions: list[str],
    test_cases: list[str],
) -> list[dict[str, str]]:
    checks: list[dict[str, str]] = []
    severities = ["critical", "high", "medium", "low"]
    for index in range(1, check_count + 1):
        payload = payloads[(index - 1) % len(payloads)]
        detection = detection_patterns[(index - 1) % len(detection_patterns)]
        exploit = exploitation_techniques[(index - 1) % len(exploitation_techniques)]
        remediation = remediation_suggestions[(index - 1) % len(remediation_suggestions)]
        test_case = test_cases[(index - 1) % len(test_cases)]

        checks.append(
            {
                "id": f"{module_code}-{index:03d}",
                "tier": module_tier,
                "family": detection,
                "name": f"{module_tier} check {index}",
                "severity": severities[index % len(severities)],
                "owasp": f"A{(index % 10) + 1}",
                "payload": payload,
                "detection_logic": detection,
                "exploitation_technique": exploit,
                "remediation": remediation,
                "test_case": test_case,
            }
        )
    return checks
