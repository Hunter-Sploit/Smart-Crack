from __future__ import annotations

import re
from fnmatch import fnmatchcase

HashcatModes = set[int]
JohnFormats = set[str]


def parse_hashcat_modes(catalog: str) -> HashcatModes:
    modes = {int(value) for value in re.findall(
        r"(?m)^[ \t]*([0-9]{1,8})[ \t]+\|[^|\n]+\|[^|\n]+$", catalog
    )}
    if not modes:
        raise ValueError("Hashcat returned no readable mode catalog")
    return modes


def parse_john_formats(catalog: str) -> JohnFormats:
    if not catalog.strip():
        raise ValueError("John returned an empty format catalog")
    if not re.fullmatch(r"[A-Za-z0-9_+.,\s-]+", catalog):
        raise ValueError("John returned an unreadable format catalog")
    labels = {token.casefold() for token in re.findall(r"[A-Za-z0-9_+.-]+", catalog)}
    if not labels:
        raise ValueError("John returned no readable format labels")
    return labels


def has_john_format(label: str, formats: JohnFormats) -> bool:
    return bool(label) and any(
        candidate != "dynamic_n" and fnmatchcase(candidate, label) for candidate in formats
    )
