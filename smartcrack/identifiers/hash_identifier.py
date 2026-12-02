from __future__ import annotations

import base64
import binascii
import json
import re
import shlex
from pathlib import Path
from typing import Any, cast

from smartcrack.models import HashCandidate


def load_patterns() -> list[dict[str, Any]]:
    patterns_path = Path(__file__).parent / "patterns.json"
    with patterns_path.open(encoding="utf-8") as f:
        return cast(list[dict[str, Any]], json.load(f))


PATTERNS = load_patterns()
COMPILED_PATTERNS = [(re.compile(row["pattern"]), row) for row in PATTERNS]


def clean_input_string(raw: str) -> str:
    """Strip whitespace, inline comments, and quotes from user/file input."""
    s = raw.strip()
    # Strip inline comment like " <hash> # comment" or " <hash> // comment"
    if " #" in s:
        s = s.split(" #", 1)[0].strip()
    elif " //" in s:
        s = s.split(" //", 1)[0].strip()
    # Strip quotes if enclosed
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        s = s[1:-1].strip()
    return s


def extract_hash_from_credential_string(raw: str) -> tuple[str, str | None, str | None]:
    """
    Extract (clean_hash, username, format_hint) from common credential/dump formats.
    Returns (raw, None, None) if no structured format is detected.
    """
    s = clean_input_string(raw)
    # Restrict account metadata parsing to documented field layouts.
    shadow = re.fullmatch(r"([^:$\r\n]+):(\$[^:\r\n]+):(?:[0-9]*:){6}[0-9]*", s)
    if shadow:
        return shadow[2], shadow[1], "/etc/shadow"

    pwdump = re.fullmatch(
        r"([^:\r\n]+):[0-9]+:([0-9A-Fa-f]{32})?:([0-9A-Fa-f]{32})?(?::[^\r\n]*)?", s
    )
    if pwdump:
        if pwdump[3]:
            return pwdump[3], pwdump[1], "pwdump (NTLM)"
        if pwdump[2]:
            return pwdump[2], pwdump[1], "pwdump (LM)"

    user, separator, rest = s.partition(":")
    digest = len(rest) in {32, 40, 56, 64, 96, 128} and bool(re.fullmatch(r"[0-9A-Fa-f]+", rest))
    if (separator and user and "$" not in user and not re.fullmatch(r"[0-9A-Fa-f]{16,}", user)
            and not re.search(r"[\x00-\x1f\x7f-\x9f]", user)
            and (rest.startswith(("$", "{")) or digest)):
        return rest, user, "user:hash"

    return s, None, None


def _calculate_confidence(pattern: dict[str, Any]) -> float:
    base: float = float(pattern.get("priority", 50)) / 100.0
    metadata = pattern.get("metadata", {}) or {}
    mtype: str | None = metadata.get("type")
    context: str = metadata.get("context", "generic") or "generic"

    if mtype == "crypt":
        return float(min(base + 0.1, 0.99))
    if mtype in {"archive", "kerberos", "ldap", "database", "app", "network", "legacy"}:
        return float(min(base + 0.05, 0.95))
    if mtype == "salted":
        return float(min(base + 0.05, 0.95))
    if mtype == "raw":
        if context == "windows" and "NTLM" in pattern["name"]:
            return float(min(base + 0.05, 0.95))
        return base

    return base


def _build_commands(candidate: HashCandidate, wordlist: str = "wordlist.txt") -> dict[str, str]:
    commands: dict[str, str] = {}
    wordlist_arg = shlex.quote(wordlist)
    if candidate.hashcat_mode is not None:
        commands["hashcat"] = f"hashcat -m {candidate.hashcat_mode} -a 0 -- hash.txt {wordlist_arg}"
    if candidate.john_format is not None:
        commands["john"] = f"john --format={candidate.john_format} --wordlist={wordlist_arg} hash.txt"
    return commands


def looks_like_jwt(text: str) -> bool:
    """Recognize compact JWS syntax without interpreting claims or checking a signature."""
    parts = text.split(".", 3)
    if len(parts) != 3:
        return False
    header, payload, signature = parts
    if not (0 < len(header) <= 2048 and 0 < len(payload) <= 65536):
        return False
    if any(not re.fullmatch(r"[A-Za-z0-9_-]*", part) for part in parts):
        return False
    try:
        decoded_header = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
        decoded_payload = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (binascii.Error, UnicodeError, ValueError, RecursionError):
        return False
    if not isinstance(decoded_header, dict) or not isinstance(decoded_payload, dict):
        return False
    alg = decoded_header.get("alg")
    return isinstance(alg, str) and bool(alg) and (bool(signature) == (alg != "none"))


def _valid_ldap_payload(encoded: str, digest_bytes: int, salted: bool) -> bool:
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except binascii.Error:
        return False
    if base64.b64encode(decoded).decode("ascii") != encoded:
        return False
    return len(decoded) > digest_bytes if salted else len(decoded) == digest_bytes


def _match_patterns(text: str, extra_note: str = "") -> list[HashCandidate]:
    candidates: list[HashCandidate] = []

    for regex, pattern in COMPILED_PATTERNS:
        match = regex.fullmatch(text)
        if match:
            metadata = pattern.get("metadata", {})
            if metadata.get("type") == "ldap" and not _valid_ldap_payload(
                match[1], metadata["digest_bytes"], metadata["salted"]
            ):
                continue
            confidence = _calculate_confidence(pattern)
            note = f"candidate pattern match (priority: {pattern.get('priority', 50)})"
            alternate_mode = pattern.get("hashcat_alternate_mode")
            if alternate_mode is not None:
                note += f"; Hashcat also uses mode {alternate_mode} in newer builds"
            if extra_note:
                note += f" {extra_note}"
            candidate = HashCandidate(
                name=pattern["name"],
                confidence=confidence,
                hashcat_mode=pattern.get("hashcat_mode"),
                hashcat_alternate_mode=alternate_mode,
                john_format=pattern.get("john_format"),
                notes=note,
            )
            candidates.append(candidate)

    if looks_like_jwt(text):
        candidates.append(HashCandidate(
            name="JWT",
            confidence=0.65,
            hashcat_mode=None,
            john_format=None,
            notes=f"compact token candidate, signature unchecked {extra_note}".strip(),
        ))

    if not candidates and len(text) in {32, 40, 64, 128} and all(c in "0123456789abcdefABCDEF" for c in text):
        note = "hex digest heuristic"
        if extra_note:
            note += f" {extra_note}"
        candidates.append(HashCandidate(
            name="Unknown Hex",
            confidence=0.40,
            hashcat_mode=None,
            john_format=None,
            notes=note,
        ))

    return candidates


def identify_hash(text: str, wordlist: str = "wordlist.txt") -> list[HashCandidate]:
    clean_text = clean_input_string(text)
    if not clean_text:
        return []

    # 1. First attempt direct match
    candidates = _match_patterns(clean_text)

    # 2. If no match or only generic Unknown Hex, try extracting from dump/shadow/user:hash format
    if not candidates or (len(candidates) == 1 and candidates[0].name == "Unknown Hex"):
        extracted_hash, _, fmt_hint = extract_hash_from_credential_string(clean_text)
        if extracted_hash != clean_text and fmt_hint:
            extracted_candidates = _match_patterns(
                extracted_hash,
                extra_note=f"(extracted from {fmt_hint})"
            )
            if fmt_hint == "pwdump (NTLM)":
                for candidate in extracted_candidates:
                    if candidate.name == "NTLM":
                        candidate.confidence = 0.95
            if extracted_candidates:
                candidates = extracted_candidates

    seen: set[tuple[str, int | None, str | None]] = set()
    unique: list[HashCandidate] = []
    for c in sorted(candidates, key=lambda x: x.confidence, reverse=True):
        key = (c.name, c.hashcat_mode, c.john_format)
        if key not in seen:
            seen.add(key)
            if len(candidates) > 1:
                c.notes += "; multiple interpretations"
            c.commands = _build_commands(c, wordlist)
            unique.append(c)

    return unique


def get_identification_table_data(candidates: list[HashCandidate]) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for c in candidates:
        hc = str(c.hashcat_mode) if c.hashcat_mode is not None else "-"
        jf = c.john_format or "-"
        hc_cmd = c.commands.get("hashcat", "-") if hasattr(c, "commands") else "-"
        j_cmd = c.commands.get("john", "-") if hasattr(c, "commands") else "-"
        rows.append({
            "candidate": c.name,
            "confidence": f"{c.confidence:.0%}",
            "hashcat_mode": hc,
            "john_format": jf,
            "hashcat_cmd": hc_cmd,
            "john_cmd": j_cmd,
            "notes": c.notes
        })
    return rows
