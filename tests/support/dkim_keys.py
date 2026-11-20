# SPDX-License-Identifier: GPL-3.0-or-later
"""DKIM keys and signing for tests."""
from __future__ import annotations

import base64
import subprocess

import dkim  # type: ignore[import-untyped]
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa


def rsa_key(bits: int) -> tuple[bytes, bytes]:
    """A PKCS#1 PEM private key and the DNS TXT record of its public key."""
    if bits < 1024:  # cryptography refuses to generate short keys; the openssl tool does
        pem = subprocess.run(["openssl", "genrsa", "-traditional", str(bits)],
                             check=True, capture_output=True).stdout
        key = serialization.load_pem_private_key(pem, None)
        assert isinstance(key, rsa.RSAPrivateKey)
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    der = key.public_key().public_bytes(serialization.Encoding.DER,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    return pem, b"v=DKIM1; k=rsa; p=" + base64.b64encode(der)


def ed25519_key() -> tuple[bytes, bytes]:
    """A base64 raw private key (what dkimpy expects) and the DNS TXT record."""
    key = ed25519.Ed25519PrivateKey.generate()
    seed = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.Raw,
                                        serialization.PublicFormat.Raw)
    return base64.b64encode(seed), b"v=DKIM1; k=ed25519; p=" + base64.b64encode(pub)


def sign(message: bytes, domain: str, selector: str, key: bytes,
         algorithm: bytes = b"rsa-sha256") -> bytes:
    """``message`` with a DKIM-Signature header prepended."""
    header: bytes = dkim.sign(message, selector.encode(), domain.encode(), key,
                              signature_algorithm=algorithm)
    return header + message
