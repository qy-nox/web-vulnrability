import hashlib
import hmac
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Annotated, Literal

from fastapi import Depends, HTTPException, Request, status

from src.utils.config import CONFIG

Role = Literal["admin", "analyst", "read-only"]
_HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
API_KEY_HASHES: dict[str, Role] = CONFIG.api_key_hashes


@dataclass(frozen=True)
class Principal:
    key_id: str
    role: Role


def hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def authenticate_api_key(api_key: str | None) -> Principal:
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    candidate_hash = hash_api_key(api_key)
    for stored_hash, role in API_KEY_HASHES.items():
        if _HASH_PATTERN.fullmatch(stored_hash) and hmac.compare_digest(
            candidate_hash, stored_hash
        ):
            return Principal(key_id=stored_hash[:12], role=role)
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing API key",
        headers={"WWW-Authenticate": "ApiKey"},
    )


async def require_auth(request: Request) -> Principal:
    return authenticate_api_key(request.headers.get("x-api-key"))


def require_roles(*allowed_roles: Role) -> Callable[..., Awaitable[Principal]]:
    async def authorize(
        principal: Annotated[Principal, Depends(require_auth)],
    ) -> Principal:
        if principal.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role",
            )
        return principal

    return authorize
