from __future__ import annotations

import os
import stat
from pathlib import Path

from smartcrack.identifiers.hash_identifier import looks_like_jwt
from smartcrack.models import DetectionResult

MAX_DETECTION_SAMPLE_BYTES = 64 * 1024

MAGIC_SIGNATURES: dict[bytes, str] = {
    b"%PDF": "pdf",
    b"Rar!\x1a\x07\x01\x00": "rar",
    b"Rar!\x1a\x07\x00": "rar",
    b"7z\xbc\xaf\x27\x1c": "7z",
    # OLE Compound Document (old Office .doc, .xls, .ppt)
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1": "office",
    # OpenSSH and PEM private key headers
    b"-----BEGIN OPENSSH PRIVATE KEY-----": "ssh",
    b"-----BEGIN RSA PRIVATE KEY-----": "ssh",
    b"-----BEGIN DSA PRIVATE KEY-----": "ssh",
    b"-----BEGIN EC PRIVATE KEY-----": "ssh",
    b"-----BEGIN PRIVATE KEY-----": "ssh",
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----": "ssh",
}

RAW_HASH_PREFIX_HINTS = {
    "$2a$": "bcrypt",
    "$2b$": "bcrypt",
    "$2y$": "bcrypt",
    "$6$": "sha512crypt",
    "$5$": "sha256crypt",
    "$1$": "md5crypt",
    "$pdf$": "pdf-hash",
    "$zip2$": "zip-hash",
    "$rar5$": "rar-hash",
    "$RAR3$": "rar-hash",
    "$7z$": "7z-hash",
    "$office$": "office-hash",
    "$oldoffice$": "office-hash",
    "$krb5": "kerberos",
    "$krb5asrep$": "kerberos-asrep",
    "$krb5tgs$": "kerberos-tgs",
    "$apr1$": "apache-md5",
    "$P$": "phpass",
    "$H$": "phpass",
    "$argon2id$": "argon2",
    "$argon2i$": "argon2",
    "$argon2d$": "argon2",
    "$8$": "cisco8",
    "$9$": "cisco9",
    "$sshng$": "ssh-hash",
    "pbkdf2_sha256$": "django-pbkdf2",
}


def detect_input(target: str) -> DetectionResult:
    """Detect file containers using bounded reads, or classify a raw hash string."""
    path = Path(target)
    try:
        file_info = path.stat() if target else None
    except (OSError, ValueError):
        file_info = None

    if file_info is not None:
        if not stat.S_ISREG(file_info.st_mode):
            return DetectionResult(path, "non_regular_file", 0.0, ["input is not a regular file"])
        try:
            flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
            with os.fdopen(os.open(path, flags), "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    return DetectionResult(path, "non_regular_file", 0.0, ["input is not a regular file"])
                sample = stream.read(MAX_DETECTION_SAMPLE_BYTES)
        except OSError:
            return DetectionResult(path, "unreadable_file", 0.0, ["could not read input file"])

        # Office Open XML files are ZIP containers. Inspect this signature before
        # the general ZIP fallback so the office extractor can be selected.
        if sample.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            if b"[Content_Types].xml" in sample and any(
                item in sample for item in (b"word/", b"xl/", b"ppt/")
            ):
                return DetectionResult(
                    input_path=path,
                    kind="office",
                    confidence=0.90,
                    reasons=["ZIP structure resembles Office Open XML"]
                )
            return DetectionResult(
                input_path=path,
                kind="zip",
                confidence=0.98,
                reasons=["ZIP magic bytes matched"]
            )

        for signature, kind in MAGIC_SIGNATURES.items():
            if sample.startswith(signature):
                return DetectionResult(
                    input_path=path,
                    kind=kind,
                    confidence=0.98,
                    reasons=[f"magic bytes matched {kind}"]
                )

        if b"\x00" in sample:
            return DetectionResult(path, "binary_file", 0.40, ["unrecognized binary file"])
        text = sample.decode("utf-8-sig", errors="ignore")
        if text.lstrip().startswith("-----BEGIN") and "PRIVATE KEY" in text:
            return DetectionResult(
                input_path=path,
                kind="ssh",
                confidence=0.95,
                reasons=["PEM private key detected"]
            )
        lines = [line.strip() for line in text.splitlines()
                 if line.strip() and not line.strip().startswith(("#", "//", ";"))]
        if lines:
            kind = "hash_dump" if any(":" in line for line in lines) else "hash_list"
            return DetectionResult(input_path=path, kind=kind, confidence=0.85,
                                   reasons=["text file containing hashes or credentials"])
        return DetectionResult(input_path=path, kind="file", confidence=0.40, reasons=["generic file"])

    target = target.removeprefix("\ufeff").strip().strip('"').strip("'")
    for prefix, kind in RAW_HASH_PREFIX_HINTS.items():
        if target.startswith(prefix):
            return DetectionResult(input_path=None, kind="raw_hash", confidence=0.90, reasons=[f"prefix matched {kind}"])

    if target.lstrip().startswith("-----BEGIN") and "PRIVATE KEY" in target:
        return DetectionResult(input_path=None, kind="private_key", confidence=0.90, reasons=["PEM private key detected"])

    if len(target) in {32, 40, 56, 64, 96, 128} and all(c in "0123456789abcdefABCDEF" for c in target):
        return DetectionResult(input_path=None, kind="raw_hash", confidence=0.80, reasons=["hex digest heuristic"])

    if looks_like_jwt(target):
        return DetectionResult(input_path=None, kind="raw_hash", confidence=0.65, reasons=["JWT token shape"])

    return DetectionResult(input_path=None, kind="unknown", confidence=0.10, reasons=["no heuristic matched"])
