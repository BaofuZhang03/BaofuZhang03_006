#!/usr/bin/env python3
"""Local compatibility check for legacy and v2 stored passwords."""

import base64
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from utils import AES_Decrypt, AES_Encrypt, encrypt_password_v2


def main() -> None:
    sample = "v2-compatible-密码"

    legacy_ciphertext = AES_Encrypt(sample)
    assert AES_Decrypt(legacy_ciphertext) == sample

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_key_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    os.environ["PASSWORD_DECRYPTION_PRIVATE_KEY_B64"] = base64.b64encode(
        private_key_pem
    ).decode("ascii")

    v2_ciphertext = encrypt_password_v2(sample, public_key_pem)
    assert AES_Decrypt(v2_ciphertext) == sample
    print("password crypto self-check passed: legacy + v2")


if __name__ == "__main__":
    main()
