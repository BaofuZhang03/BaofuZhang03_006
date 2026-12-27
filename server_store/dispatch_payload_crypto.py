from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from typing import Any

from cryptography.fernet import Fernet, InvalidToken


PAYLOAD_KEY_ENV = "DISPATCH_PAYLOAD_ENCRYPTION_KEY"


def _cipher(key: str | None = None) -> Fernet:
    key = str(key or os.getenv(PAYLOAD_KEY_ENV) or "").strip()
    if not key:
        raise RuntimeError(f"{PAYLOAD_KEY_ENV} 未配置")
    try:
        encoded_key = key.encode("ascii")
        try:
            return Fernet(encoded_key)
        except Exception:
            if not re.fullmatch(r"[0-9a-fA-F]{64}", key):
                raise
            return Fernet(base64.urlsafe_b64encode(bytes.fromhex(key)))
    except Exception as exc:
        raise RuntimeError(f"{PAYLOAD_KEY_ENV} 无效") from exc


def encrypt_dispatch_payload(payload: dict[str, Any], key: str | None = None) -> str:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return _cipher(key).encrypt(raw).decode("ascii")


def decrypt_dispatch_payload(token: str, key: str | None = None) -> dict[str, Any]:
    try:
        raw = _cipher(key).decrypt(str(token or "").encode("ascii"))
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, TypeError, InvalidToken) as exc:
        raise ValueError("任务 payload 解密失败") from exc
    if not isinstance(payload, dict):
        raise ValueError("解密后的任务 payload 必须是对象")
    return payload


def derive_dispatch_payload_key(secret: str, context: str) -> str:
    material = f"{str(context or '').strip()}\0{str(secret or '').strip()}".encode("utf-8")
    return base64.urlsafe_b64encode(hashlib.sha256(material).digest()).decode("ascii")


def generate_dispatch_payload_key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
