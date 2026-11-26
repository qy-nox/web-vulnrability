TIER_NAME = "Tier 9: Advanced SSL/TLS"
TIER_CODE = "TIER9_SSL_TLS"
CHECK_COUNT = 95
FAMILIES = [
    "beast-crime-breach-poodle",
    "tls-downgrade",
    "cert-validation",
    "heartbleed",
    "ocsp-stapling",
]


def build_checks() -> list[dict[str, str]]:
    checks: list[dict[str, str]] = []
    for index in range(1, CHECK_COUNT + 1):
        family = FAMILIES[(index - 1) % len(FAMILIES)]
        checks.append(
            {
                "id": f"{TIER_CODE}-{index:03d}",
                "tier": TIER_NAME,
                "family": family,
                "name": f"{family} check {index}",
                "severity": ["critical", "high", "medium", "low"][index % 4],
                "owasp": f"A{(index % 10) + 1}",
            }
        )
    return checks
