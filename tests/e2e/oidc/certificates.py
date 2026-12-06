"""Throwaway certificates: a CA that only the app process trusts and a leaf
the browser is told to accept by the hash of its public key alone."""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path

import trustme
from cryptography import x509
from cryptography.hazmat.primitives import serialization

PRIVATE_FILE_MODE = 0o600


@dataclass(frozen=True)
class ThrowawayTls:
    ca_certificate: Path
    leaf_certificate: Path
    leaf_key: Path
    leaf_spki_sha256_base64: str


def issue_throwaway_tls(directory: Path, name: str, dns_names: list[str]) -> ThrowawayTls:
    """A CA and one leaf for ``dns_names`` with its own key, written under ``directory``."""
    authority = trustme.CA()
    leaf = authority.issue_cert(*dns_names, common_name=f"{name} throwaway leaf")
    tls = ThrowawayTls(
        ca_certificate=directory / f"{name}-ca.pem",
        leaf_certificate=directory / f"{name}-leaf.pem",
        leaf_key=directory / f"{name}-leaf-key.pem",
        leaf_spki_sha256_base64=_spki_sha256_base64(leaf.cert_chain_pems[0].bytes()),
    )
    authority.cert_pem.write_to_path(tls.ca_certificate)
    leaf.cert_chain_pems[0].write_to_path(tls.leaf_certificate)
    tls.leaf_key.touch(mode=PRIVATE_FILE_MODE)
    leaf.private_key_pem.write_to_path(tls.leaf_key)
    return tls


def _spki_sha256_base64(certificate_pem: bytes) -> str:
    spki = (
        x509.load_pem_x509_certificate(certificate_pem)
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()
