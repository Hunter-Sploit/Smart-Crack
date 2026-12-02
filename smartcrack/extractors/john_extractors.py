from __future__ import annotations

import os
import re
import stat
import struct
from pathlib import Path
from typing import BinaryIO

from smartcrack.models import ExtractedHash
from smartcrack.utils.subprocess_safe import MAX_CAPTURE_BYTES, run_command, which

EXTRACTOR_MAP = {
    "pdf": ("pdf2john", "pdf2john.pl"),
    "zip": ("zip2john",),
    "rar": ("rar2john",),
    "7z": ("7z2john.pl", "7z2john"),
    "office": ("office2john", "office2john.py"),
    "ssh": ("ssh2john", "ssh2john.py"),
}

# Jumbo helpers can include an account field and trailing archive metadata.
# Extract only the tagged ciphertext. Keep embedded fields and closing markers.
PAYLOAD_PATTERNS = {
    "pdf": r"\$pdf\$[0-9]+\*[0-9]+\*[0-9]+\*-?[0-9]+\*[01](?:\*[0-9]+\*(?:[0-9a-f]{2})+){3,5}",
    "zip": r"\$(?:zip2\$\*[0-9a-f*]+\*\$/zip2\$|pkzip\$[0-9a-f]+(?:\*[0-9a-f]+){3,}\*\$/pkzip\$)",
    "rar": (
        r"\$(?:rar3\$\*0\*[0-9a-f]{16}\*[0-9a-f]{32}|"
        r"rar3\$\*1\*[0-9a-f]{16}\*[0-9a-f]{8}\*[0-9]{1,20}\*[0-9]{1,20}"
        r"\*1\*(?:[0-9a-f]{2})+\*3[0-5]|rar5\$16\$[0-9a-f]{32}\$[0-9]{1,2}"
        r"\$[0-9a-f]{32}\$8\$[0-9a-f]{16})"
    ),
    "7z": (
        r"\$7z\$[0-9]{1,3}\$[0-9]{1,2}\$[0-9]{1,2}\$[0-9a-f]*"
        r"\$[0-9]{1,2}\$[0-9a-f]{32}(?:\$[0-9]{1,20}){3}"
        r"\$(?:[0-9a-f]{2})+(?:\$[0-9]{1,20}(?:\$[0-9a-f]*){1,2})?"
    ),
    "office": (
        r"\$(?:office\$\*(?:2007|2010|2013)\*[0-9]+\*(?:128|256)\*16"
        r"\*[0-9a-f]{32}\*[0-9a-f]{32}\*(?:[0-9a-f]{2}){16,32}|"
        r"oldoffice\$[01](?:\*[0-9a-f]{32}){3}|"
        r"oldoffice\$[34](?:\*[0-9a-f]{32}){2}\*[0-9a-f]{40}|"
        r"oldoffice\$3(?:\*[0-9a-f]{32}){2}\*[0-9a-f]{40}\*[0-9a-f]{64})"
    ),
    "ssh": (
        r"\$sshng\$[0-9]\$[0-9]{1,4}\$(?:[0-9a-f]{2})+"
        r"\$[0-9]{1,10}\$(?:[0-9a-f]{2})+(?:\$[0-9]{1,10}\$[0-9]{1,10})?"
    ),
}
PAYLOAD_REGEX = {
    kind: re.compile(rf"(?:^|:)({pattern})(?=:|$)", re.IGNORECASE)
    for kind, pattern in PAYLOAD_PATTERNS.items()
}


def _extract_payload(line: str, kind: str) -> str | None:
    regex = PAYLOAD_REGEX.get(kind)
    match = regex.search(line.strip()) if regex else None
    if not match:
        return None
    payload = match[1]
    if kind == "ssh":
        fields = payload.split("$")
        if len(fields[4]) != 2 * int(fields[3]) or len(fields[6]) != 2 * int(fields[5]):
            return None
    elif kind == "7z":
        fields = payload.split("$")
        if len(fields[5]) != 2 * int(fields[4]) or len(fields[11]) != 2 * int(fields[9]):
            return None
    elif kind == "rar" and payload.casefold().startswith("$rar3$*1*"):
        fields = payload.split("*")
        if len(fields[7]) != 2 * int(fields[4]):
            return None
    return payload


def check_inline_payload(payload: str) -> None:
    """Keep backend file references out of text batches and helper payloads."""
    if re.search(r"(?:^|:)\$rar3\$\*1(?:\*[^*:]*){4}\*0\*", payload, re.IGNORECASE):
        raise ValueError("File-backed RAR3 records are unsupported. Use the original RAR archive.")
    if re.search(r"(?:^|:)\$zip2\$[^\r\n]*\*ZFILE\*", payload, re.IGNORECASE):
        raise ValueError("File-backed AES ZIP records require the original ZIP archive.")
    match = re.search(r"(?:^|:)\$(pkzip2?)\$([^:]+)", payload, re.IGNORECASE)
    if match:
        tag, body = match[1].lower(), match[2]
        fields = body.lower().split("*")
        if fields[0] not in "12345678" or len(fields[0]) != 1:
            raise ValueError("Malformed John PKZIP record")
        cursor = 2
        for _ in range(int(fields[0])):
            data_type = fields[cursor] if cursor < len(fields) else ""
            if data_type == "3":
                raise ValueError("File-backed John PKZIP records are unsupported. Use an inline record.")
            if data_type not in {"1", "2"}:
                raise ValueError("Malformed John PKZIP record")
            cursor += (6 if data_type == "1" else 11) + (tag == "pkzip2")
        if fields[cursor:] != [f"$/{tag}$"]:
            raise ValueError("Malformed John PKZIP record")


# The helper can emit ZFILE, but the verified John ZIP decoder requires inline data.
# Recognize references only while processing helper output for an explicit archive.
ZIP_REFERENCE = re.compile(
    r"(?:^|:)(?P<prefix>\$zip2\$\*0\*(?P<strength>[123])\*0\*"
    r"(?P<salt>[0-9a-f]{16,32})\*(?P<verifier>[0-9a-f]{4})\*(?P<size>[0-9a-f]{1,16})\*)"
    r"ZFILE\*(?P<file>[^*\x00-\x1f\x7f]+)\*(?P<header>[0-9a-f]{1,16})\*"
    r"(?P<data>[0-9a-f]{1,16})(?P<suffix>\*(?P<auth>[0-9a-f]{20})\*\$/zip2\$)(?=:|$)"
)
ZIP_REFERENCE_PREFIX = re.compile(r"(?:^|:)\$zip2\$\*(?:[0-9a-f]+\*){6}ZFILE\*")
ZIP_LOCAL_HEADER = struct.Struct("<4s5H3I2H")


def _inline_zip_reference(
    reference: re.Match[str], archive: Path, helper_path: Path, stream: BinaryIO, budget: int,
) -> str:
    # Match an expected name, then read only from the already-open archive.
    if reference["file"] not in {str(archive), str(helper_path)}:
        raise ValueError("AES ZIP reference does not name the input archive")

    length, header_offset, data_offset = (
        int(reference[field], 16) for field in ("size", "header", "data")
    )
    prefix, suffix = reference["prefix"], reference["suffix"]
    if len(prefix) + 2 * length + len(suffix) + 1 > budget:
        raise ValueError("File-backed AES ZIP entry is too large for bounded inline conversion")

    salt = bytes.fromhex(reference["salt"])
    verifier = bytes.fromhex(reference["verifier"])
    auth = bytes.fromhex(reference["auth"])
    if len(salt) != 4 * int(reference["strength"]) + 4:
        raise ValueError("AES ZIP reference has the wrong salt length")

    original = os.fstat(stream.fileno())
    if (header_offset + ZIP_LOCAL_HEADER.size > data_offset
            or data_offset + length + len(auth) > original.st_size):
        raise ValueError("AES ZIP reference points outside the archive")

    stream.seek(header_offset)
    header = stream.read(ZIP_LOCAL_HEADER.size)
    if len(header) != ZIP_LOCAL_HEADER.size:
        raise ValueError("AES ZIP local header is truncated")
    signature, _, zip_flags, method, *fields = ZIP_LOCAL_HEADER.unpack(header)
    name_length, extra_length = fields[-2:]
    salt_offset = header_offset + ZIP_LOCAL_HEADER.size + name_length + extra_length
    if (signature != b"PK\x03\x04" or method != 99 or not zip_flags & 1
            or salt_offset + len(salt) + len(verifier) != data_offset):
        raise ValueError("AES ZIP reference does not match the local file header")

    stream.seek(salt_offset)
    if stream.read(len(salt) + len(verifier)) != salt + verifier:
        raise ValueError("AES ZIP reference does not match the archive salt or verifier")
    ciphertext = stream.read(length)
    if len(ciphertext) != length or stream.read(len(auth)) != auth:
        raise ValueError("AES ZIP reference does not match the archive data or authentication tag")
    return f"{prefix}{ciphertext.hex()}{suffix}"


def extract_hash(path: Path, kind: str) -> list[ExtractedHash]:
    """Run the matching John helper and return validated ciphertext fields."""
    tools = EXTRACTOR_MAP.get(kind)
    if tools is None:
        return []
    binary = next((found for tool in tools if (found := which(tool))), None)
    if binary is None:
        raise ValueError(f"Missing John {kind} extractor. Install {' or '.join(tools)} and check PATH")
    archive = path.resolve()
    if re.search(r"[\x00-\x1f\x7f-\x9f]", str(archive)):
        raise ValueError("Extractor input path contains control characters")
    if kind != "zip":
        return _extract(binary, archive, kind)

    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(archive, flags), "rb") as stream:
        original = os.fstat(stream.fileno())
        if not stat.S_ISREG(original.st_mode):
            raise ValueError("ZIP extraction requires a regular archive file")
        # On Linux, give the helper an alias of the pinned descriptor. A rename
        # or symlink swap cannot redirect its open to another file or a FIFO.
        helper_path = Path(f"/proc/{os.getpid()}/fd/{stream.fileno()}")
        if not helper_path.is_file():
            helper_path = archive
        extracted = _extract(binary, archive, kind, stream, helper_path)
        try:
            current = archive.lstat()
        except FileNotFoundError:
            raise ValueError("ZIP archive changed during extraction") from None
        if (not _same_archive(original, os.fstat(stream.fileno()))
                or not _same_archive(original, current)):
            raise ValueError("ZIP archive changed during extraction")
        return extracted


def _same_archive(left: os.stat_result, right: os.stat_result) -> bool:
    return os.path.samestat(left, right) and (
        left.st_size, left.st_mtime_ns, left.st_ctime_ns
    ) == (right.st_size, right.st_mtime_ns, right.st_ctime_ns)


def _extract(
    binary: str, archive: Path, kind: str, stream: BinaryIO | None = None, helper_path: Path | None = None,
) -> list[ExtractedHash]:
    if helper_path is None:
        helper_path = archive
    result = run_command([binary, str(helper_path)], timeout=300, stop_on_stdout_overflow=True)
    if result.stdout.startswith("[output truncated;"):
        raise ValueError(f"John {kind} extractor output exceeded the capture limit")
    if result.code == -1:
        if "Command timed out" in result.stderr:
            raise ValueError(f"John {kind} extractor timed out")
        raise ValueError(f"Could not run the John {kind} extractor; check its interpreter and dependencies")
    if result.code:
        if kind == "office" and (
            "olefile python module is missing" in result.stderr
            or "No module named 'olefile'" in result.stderr
        ):
            raise ValueError("The John Office extractor requires olefile in its Python environment")
        raise ValueError(f"John {kind} extractor failed (exit status {result.code})")

    extracted = []
    seen: set[str] = set()
    budget = MAX_CAPTURE_BYTES
    for line in result.stdout.splitlines():
        payload = _extract_payload(line, kind)
        reference_start = ZIP_REFERENCE_PREFIX.search(line) if stream is not None else None
        if reference_start and stream is not None:
            if payload is not None or ZIP_REFERENCE_PREFIX.search(line, reference_start.end()):
                raise ValueError("Ambiguous AES ZIP extractor output")
            reference = ZIP_REFERENCE.match(line, reference_start.start())
            if reference is None:
                raise ValueError("Malformed file-backed AES ZIP reference")
            payload = _inline_zip_reference(reference, archive, helper_path, stream, budget)
        if payload:
            check_inline_payload(payload)
            if payload in seen:
                continue
            seen.add(payload)
            budget -= len(payload) + 1
            if budget < 0:
                raise ValueError(f"John {kind} extractor output exceeded the capture limit")
            extracted.append(ExtractedHash(source=kind, raw_hash=payload))
        elif kind in {"rar", "zip"}:
            check_inline_payload(line)
    if not extracted and result.stdout.strip():
        raise ValueError(f"John {kind} extractor returned no recognized inline hash records")
    return extracted
