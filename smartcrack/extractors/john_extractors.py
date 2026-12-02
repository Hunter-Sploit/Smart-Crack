from __future__ import annotations

from pathlib import Path

from smartcrack.models import ExtractedHash
from smartcrack.utils.subprocess_safe import run_command, which

EXTRACTOR_MAP = {
    "pdf": "pdf2john",
    "zip": "zip2john",
    "rar": "rar2john",
    "7z": "7z2john.pl",
    "office": "office2john",
    "ssh": "ssh2john",
}

HASH_MARKERS: dict[str, tuple[str, ...]] = {
    "pdf": ("$pdf$",),
    "zip": ("$pkzip$", "$zip2$"),
    "rar": ("$rar3$", "$rar5$", "$rar$"),
    "7z": ("$7z$",),
    "office": ("$office$", "$oldoffice$"),
    "ssh": ("$sshng$", "$ssh$"),
}


def _extract_payload(line: str, kind: str) -> str | None:
    lowered = line.lower()
    positions = [lowered.find(marker) for marker in HASH_MARKERS.get(kind, ())]
    positions = [position for position in positions if position >= 0]
    if not positions:
        return None
    return line[min(positions):].strip()


def extract_hash(path: Path, kind: str) -> list[ExtractedHash]:
    """Invoke a known John helper and retain the complete tagged hash payload."""
    tool = EXTRACTOR_MAP.get(kind)
    binary = which(tool) if tool else None
    if not binary:
        return []
    result = run_command([binary, str(path.resolve())], timeout=300)
    if result.code != 0 or not result.stdout.strip():
        return []

    extracted: list[ExtractedHash] = []
    for line in result.stdout.splitlines():
        payload = _extract_payload(line.strip(), kind)
        if payload:
            extracted.append(ExtractedHash(source=kind, raw_hash=payload))
    return extracted
