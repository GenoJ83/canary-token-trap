"""Synthetic HMAC-verifiable canary token generator and persistent JSON registry."""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import pathlib
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class CanaryToken:
    token_id: str
    token_type: str  # API_KEY, DB_URI, WEB_URL, ENV_SECRET
    value: str
    placement: str
    created_at: str
    integrity_hmac: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> CanaryToken:
        return cls(
            token_id=str(d["token_id"]),
            token_type=str(d["token_type"]),
            value=str(d["value"]),
            placement=str(d["placement"]),
            created_at=str(d["created_at"]),
            integrity_hmac=str(d["integrity_hmac"]),
        )


class CanaryRegistry:
    """Manages generation, HMAC verification, and persistence of defensive honey-tokens."""

    PREFIX_BY_TYPE = {
        "API_KEY": "CANARY_API",
        "DB_URI": "CANARY_DB",
        "WEB_URL": "CANARY_URL",
        "ENV_SECRET": "CANARY_ENV",
    }

    def __init__(self, signing_salt: str = "canary-local-integrity-salt") -> None:
        self.signing_salt = signing_salt
        self.tokens: list[CanaryToken] = []

    def _sign(self, token_id: str, value: str, placement: str) -> str:
        msg = f"{token_id}|{value}|{placement}".encode("utf-8")
        return hmac.new(self.signing_salt.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:24]

    def mint(self, token_id: str, token_type: str, placement: str, seed_material: str) -> CanaryToken:
        t_type = token_type.upper()
        if t_type not in self.PREFIX_BY_TYPE:
            raise ValueError(f"Unsupported token_type: {token_type}")
        digest = hashlib.sha256(f"{token_id}:{placement}:{seed_material}".encode("utf-8")).hexdigest()[:16].upper()
        prefix = self.PREFIX_BY_TYPE[t_type]
        if t_type == "WEB_URL":
            value = f"https://canary.internal.example/t/{prefix}_{digest}"
        elif t_type == "DB_URI":
            value = f"postgresql://canary_ro:{prefix}_{digest}@db-trap.internal.example:5432/audit"
        else:
            value = f"{prefix}_{digest}"
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        tok = CanaryToken(
            token_id=token_id,
            token_type=t_type,
            value=value,
            placement=placement,
            created_at=now,
            integrity_hmac=self._sign(token_id, value, placement),
        )
        self.tokens.append(tok)
        return tok

    def verify_integrity(self, tok: CanaryToken) -> bool:
        expected = self._sign(tok.token_id, tok.value, tok.placement)
        return hmac.compare_digest(expected, tok.integrity_hmac)

    def save(self, path: str | pathlib.Path) -> pathlib.Path:
        out = pathlib.Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"version": "1.0.0", "tokens": [t.to_dict() for t in self.tokens]}, indent=2), encoding="utf-8")
        return out

    @classmethod
    def load(cls, path: str | pathlib.Path, signing_salt: str = "canary-local-integrity-salt") -> CanaryRegistry:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        reg = cls(signing_salt=signing_salt)
        reg.tokens = [CanaryToken.from_dict(item) for item in data.get("tokens", [])]
        return reg
