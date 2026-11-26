TIER_NAME = "Tier 7: Authentication & Session"
TIER_CODE = "TIER7_AUTH_SESSION"
CHECK_COUNT = 100
FAMILIES = [
    "mfa-bypass",
    "session-fixation",
    "token-replay",
    "password-reset",
    "ldap-injection",
    "kerberos-exploitation",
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
