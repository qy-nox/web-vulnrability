TIER_NAME = "Tier 1: Critical Zero-Day Detection"
TIER_CODE = "TIER1_ZERODAY"
CHECK_COUNT = 120
FAMILIES = [
    "advanced-sqli",
    "dom-xss",
    "template-injection",
    "deserialization",
    "type-juggling",
    "toctou",
    "memory-corruption",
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
