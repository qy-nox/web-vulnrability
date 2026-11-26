TIER_NAME = "Tier 3: Cloud & Infrastructure Security"
TIER_CODE = "TIER3_CLOUD_INFRA"
CHECK_COUNT = 105
FAMILIES = [
    "aws-misconfig",
    "azure-misconfig",
    "gcp-misconfig",
    "kubernetes",
    "terraform",
    "bucket-exposure",
    "secret-detection",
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
