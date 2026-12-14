# SPDX-License-Identifier: GPL-3.0-or-later
"""DKIM keys and signing for tests."""
from __future__ import annotations

import base64
import hashlib
import re
import subprocess

import dkim  # type: ignore[import-untyped]
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa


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


def sign_by_hand(message: bytes, domain: str, selector: str, key: bytes, *,
                 names: bytes = b"from", tag: bytes = b"q=dns/txt",
                 length: int | None = None) -> bytes:
    """``message`` with a relaxed/simple rsa-sha256 signature that dkimpy would not write:
    ``names`` is the h= tag as written (it need not name From), ``tag`` one more tag as
    written, and the body hash covers the first ``length`` bytes. A name signs the last field
    of that name, once; a name without one (left) signs nothing, as the standard says."""
    def relaxed(name: bytes, value: bytes) -> bytes:
        return name + b":" + re.sub(rb"[ \t]+", b" ", value.replace(b"\r\n", b"")).strip()
    head, _, body = message.partition(b"\r\n\r\n")
    fields = {name.lower(): value for name, _, value in
              (line.partition(b":") for line in head.split(b"\r\n"))}
    bh = base64.b64encode(hashlib.sha256(body[:length]).digest())
    field = (f" v=1; a=rsa-sha256; c=relaxed/simple; d={domain}; s={selector}; h=".encode()
             + names + b"; bh=" + bh + b";" + tag + b"; b=")
    wanted = [name.lower() for name in re.split(rb"\s*:\s*", names)]
    signed = b"".join(relaxed(name, fields.pop(name)) + b"\r\n"
                      for name in wanted if name in fields)
    private = serialization.load_pem_private_key(key, None)
    assert isinstance(private, rsa.RSAPrivateKey)
    b = private.sign(signed + relaxed(b"dkim-signature", field), padding.PKCS1v15(),
                     hashes.SHA256())
    return b"DKIM-Signature:" + field + base64.b64encode(b) + b"\r\n" + message
