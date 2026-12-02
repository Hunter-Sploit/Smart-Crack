from __future__ import annotations

import base64
import hashlib
import re
import shlex

import pytest

from smartcrack.detectors.input_detector import detect_input
from smartcrack.identifiers.hash_identifier import PATTERNS, identify_hash

HEX = "0123456789abcdef"
D32 = HEX * 2
D40 = HEX * 2 + HEX[:8]
D64 = HEX * 4


def office(year: int, bits: int, final_length: int) -> str:
    return f"$office$*{year}*100000*{bits}*16*{D32}*{D32}*" + "b" * final_length


@pytest.mark.parametrize(
    ("value", "name", "mode", "john"),
    [
        ("$md5,rounds=904$4ol8A9yh$$" + "a" * 22, "SunMD5", 3300, "sunmd5"),
        ("$md5$rounds=904$4ol8A9yh$" + "a" * 22, "SunMD5 (alternate rounds syntax)", None, "sunmd5"),
        ("$sha1$20000$salt$" + "a" * 28, "sha1crypt", None, "sha1crypt"),
        ("$apr1$salt$" + "a" * 22, "Apache MD5 (apr1)", 1600, "md5crypt"),
        ("_" + "a" * 19, "BSDi Crypt", 12400, "bsdicrypt"),
        ("$H$9" + "a" * 30, "phpass (portable)", 400, "phpass"),
        ("$WPAPSK$smartcrack#" + "a" * 475, "WPA-PBKDF2", None, "wpapsk"),
        ("$rar5$16$" + D32 + "$15$" + D32 + "$8$" + HEX, "RAR5", 13000, "rar5"),
        (f"$RAR3$*0*{HEX}*{D32}", "RAR3-hp", 12500, "rar"),
        ("$zip2$*0*1*0*0675369741458183*5dc5*0**36b85538918416712640*$/zip2$", "ZIP", 13600, "zip"),
        ("$pkzip$1*1*2*0*e4*$/pkzip$", "PKZIP (John wire format)", None, "pkzip"),
        (f"$7z$0$14$0$$11${D32}$1$16$12${D32}", "7-Zip", 11600, "7z"),
        (office(2007, 128, 40), "MS Office", 9400, "office"),
        (office(2010, 128, 64), "MS Office 2010", 9500, "office"),
        (office(2013, 256, 64), "MS Office 2013", 9600, "office"),
        (f"$oldoffice$3*{D32}*{D32}*{D40}", "MS Office (old SHA1)", 9800, "oldoffice"),
        (f"$pdf$1*2*40*-1*0*16*{D32}*32*{D64}*32*{D64}", "PDF", 10400, "pdf"),
        (f"$pdf$4*4*128*-4*1*16*{D32}*32*{D64}*32*{D64}", "PDF 1.4–1.6", 10500, "pdf"),
        (f"$pdf$5*5*256*-4*1*16*{D32}*32*{D64}*32*{D64}", "PDF revision 5", 10600, "pdf"),
        (f"$pdf$5*6*256*-4*1*16*{D32}*32*{D64}*32*{D64}", "PDF revision 6", 10700, "pdf"),
        ("{SHA}uJ6qx+YUFzQbcQtyd2gpTQ5qJ3s=", "LDAP SHA1", 101, "raw-sha1"),
        ("{SSHA}bPXG4M1KkwZh2Hbgnuoszvpat0T/OS86", "LDAP SSHA1", 111, "salted-sha1"),
        ("{SSHA256}L5Wk0zPY2lmoR5pH20zngq37KkxFwgTquEhx95rxfVk3Ng==", "LDAP SSHA256", 1411, None),
        ("{SSHA512}" + "A" * 88, "LDAP SSHA512", 1711, "ssha512"),
        ("0x0100" + "a" * 88, "MSSQL 2000", 131, "mssql"),
        ("0x0200" + "a" * 136, "MSSQL 2012+", 1731, "mssql12"),
        (f"sha1$salt${D40}", "Django SHA1", 124, None),
        ("$LM$" + HEX, "LM (John wire format)", None, "lm"),
        ("admin$nMjFM0rdC9iOc+xIFsGEm3LtAeGZhn", "Juniper NetScreen (John wire format)", None, "md5ns"),
        ("dRRVnUmUHXOTt9nk", "Cisco PIX MD5", 2400, "pix-md5"),
        ("YjDBNr.A0AN7DA8s:4684", "Cisco ASA MD5", 2410, None),
        ("$8$" + "a" * 14 + "$" + "b" * 43, "Cisco Type 8 (PBKDF2-SHA256)", 9200, "pbkdf2-hmac-sha256"),
        ("$9$" + "a" * 14 + "$" + "b" * 43, "Cisco Type 9 (scrypt)", 9300, "scrypt"),
        ("a" * 64, "SHA3-256", 17400, "dynamic_380"),
        ("a" * 128, "Whirlpool", 6100, "whirlpool"),
        ("a" * 56, "SHA-224", 1300, "raw-sha224"),
        ("a" * 40, "RIPEMD-160", 6000, "ripemd-160"),
        ("O$SCOTT#" + HEX, "Oracle H type (John wire format)", None, "oracle"),
        (f"{HEX}:SCOTT", "Oracle H type", 3100, None),
        (f"{D32}:aB8", "vBulletin <3.8.5", 2611, None),
        (f"{D32}:" + "Ab" * 15, "vBulletin >=3.8.5", 2711, None),
        ("$dynamic_1007$" + D32 + "$Ab3", "vBulletin (John dynamic_1007)", None, "dynamic_1007"),
        ("$dynamic_2006$" + D32 + "$" + "a" * 30, "vBulletin (John dynamic_2006)", None, "dynamic_2006"),
        ("$IPB2$2e75504633$" + D32, "IPB2 (John wire format)", None, "ipb2"),
        ("$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ$dGVzdHRhZw", "Argon2", 34000, "argon2"),
        ("deadbeef", "CRC32", None, None),
        ("deadbeef:00000000", "CRC32 (Hashcat seeded form)", 11500, None),
        ("$crc32$00000000.deadbeef", "CRC32 (John wire format)", None, "crc32"),
        ("pbkdf2_sha256$10000$salt$" + "A" * 43 + "=", "Django PBKDF2-SHA256", 10000, None),
        ("$django$*1*pbkdf2_sha256$10000$salt$" + "A" * 43 + "=", "Django PBKDF2-SHA256 (John wire format)", None, "django"),
        (f"$krb5asrep$23$alice@example.test:{D32}${D64}", "Kerberos 5 AS-REP", 18200, "krb5asrep"),
        (f"$krb5tgs$17$host$EXAMPLE.TEST${D32[:24]}${D64}", "Kerberos 5 TGS etype 17", 19600, "krb5tgs-sha1"),
        (f"$sshng$6$8${HEX}$16${D32}", "SSH Private Key (6)", 22921, "ssh"),
    ],
)
def test_registry_wire_format(value, name, mode, john):
    candidate = next(c for c in identify_hash(value) if c.name == name)
    assert candidate.hashcat_mode == mode
    assert candidate.john_format == john


@pytest.mark.parametrize(
    ("value", "excluded"),
    [
        ("$6$", "sha512crypt"),
        ("$5$salt$short", "sha256crypt"),
        ("$1$salt$bogus", "md5crypt"),
        ("$2b$03$" + "a" * 53, "bcrypt"),
        ("$2b$12$" + "a" * 52 + "!", "bcrypt"),
        ("$argon2id$placeholder", "Argon2"),
        ("$krb5tgs$17$junk", "Kerberos"),
        ("$pdf$1*2*40*", "PDF"),
        ("$zip2$*0*1*0", "ZIP"),
        ("$office$*2010*100000", "MS Office 2010"),
        ("$sshng$0$08", "SSH Private Key"),
        ("{SHA}ab==", "LDAP SHA1"),
        ("0x0200" + "a" * 82, "MSSQL 2012+"),
        ("bare.domain.test", "JWT"),
        ("a" * 96, "Whirlpool"),
        (f"user::DOMAIN:{HEX}:{D32}:a", "NTLMv2"),
    ],
)
def test_malformed_input_does_not_inherit_a_backend(value, excluded):
    assert excluded not in {candidate.name for candidate in identify_hash(value)}


def test_ambiguous_digest_candidates_are_marked_and_command_is_quoted():
    digest = hashlib.md5(b"synthetic audit input").hexdigest()
    wordlist = "-word list;synthetic.txt"
    candidates = identify_hash(digest, wordlist)
    assert {"MD5", "NTLM"} <= {candidate.name for candidate in candidates}
    assert all("multiple interpretations" in candidate.notes for candidate in candidates)
    md5 = next(candidate for candidate in candidates if candidate.name == "MD5")
    assert shlex.split(md5.commands["hashcat"])[-3:] == ["--", "hash.txt", wordlist]


def test_jwt_header_and_claim_shape_do_not_imply_signature_verification():
    token = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJzeW50aGV0aWMifQ."
    candidate = identify_hash(token)[0]
    assert candidate.name == "JWT"
    assert "signature unchecked" in candidate.notes
    assert candidate.hashcat_mode is None and candidate.john_format is None
    assert detect_input(token).kind == "raw_hash"
    assert detect_input("bare.domain.test").kind == "unknown"


def test_pwdump_hint_prefers_ntlm_without_mangling_salted_hash():
    assert identify_hash(f"alice:1000:{D32}:{D32}:::")[0].name == "NTLM"
    assert identify_hash(f"{D32}:{D32}")[0].name == "MD5 with salt (variant unknown)"


@pytest.mark.parametrize(("tag", "name", "digest_bytes"), [
    ("SSHA", "LDAP SSHA1", 20),
    ("SSHA256", "LDAP SSHA256", 32),
    ("SSHA512", "LDAP SSHA512", 64),
])
@pytest.mark.parametrize("salt_bytes", [1, 2, 3])
def test_ldap_salted_hashes_allow_minimum_salt_and_each_padding(tag, name, digest_bytes, salt_bytes):
    digest = bytes(range(digest_bytes))
    encoded = base64.b64encode(digest + b"x" * salt_bytes).decode("ascii")
    assert name in {c.name for c in identify_hash(f"{{{tag}}}{encoded}")}


@pytest.mark.parametrize(("tag", "name", "digest_bytes"), [
    ("SSHA", "LDAP SSHA1", 20),
    ("SSHA256", "LDAP SSHA256", 32),
    ("SSHA512", "LDAP SSHA512", 64),
])
def test_ldap_salted_hashes_reject_short_digest_empty_salt_and_bad_base64(tag, name, digest_bytes):
    full = base64.b64encode(b"\0" * (digest_bytes + 2)).decode("ascii")
    for encoded in (
        base64.b64encode(b"\0" * (digest_bytes - 1)).decode("ascii"),
        base64.b64encode(b"\0" * digest_bytes).decode("ascii"),
        full[:5] + "%" + full[6:],
        full[:5] + "=" + full[6:],
        full + "=",
    ):
        assert name not in {c.name for c in identify_hash(f"{{{tag}}}{encoded}")}


def test_ldap_sha1_requires_exact_digest_and_canonical_padding():
    assert any(c.name == "LDAP SHA1" for c in identify_hash("{SHA}" + "A" * 27 + "="))
    for malformed in ("A" * 26 + "B=", "A" * 28, "A" * 26 + "=="):
        assert not identify_hash("{SHA}" + malformed)


@pytest.mark.parametrize(("value", "name", "mode"), [
    ("$6$fixture-salt$3W.B0jgYX4JGFLl1Mcg9u2JysoStAqo4X5wkG/kbzEsVxPKcgDc28t7UCkbFVvaeTYWH/SKN8ZAWqfZ7tmvC01", "sha512crypt", 1800),
    ("$5$fixture-salt$AEtKwsN7.Ph6TUuwPGOPTfjdHyMgRUuNOFHgO4b.Cj7", "sha256crypt", 7400),
    ("$1$fix-salt$FZERRhjef0gKbp8bcVjCu.", "md5crypt", 500),
    ("$apr1$fix-salt$YTrzdt0XG8C/enPt49Pa90", "Apache MD5 (apr1)", 1600),
])
def test_crypt_salts_use_different_grammar_from_encoded_digest(value, name, mode):
    candidate = next(c for c in identify_hash(value) if c.name == name)
    assert candidate.hashcat_mode == mode
    marker, salt, digest = value[1:].split("$")
    for malformed in ("bad:salt", "bad$salt", "bad\nsalt", "bad salt", salt * 3):
        assert name not in {c.name for c in identify_hash(f"${marker}${malformed}${digest}")}
    assert name not in {c.name for c in identify_hash(f"${marker}${salt}${digest[:-1]}-")}


def test_raw_digest_metadata_matches_the_declared_pattern():
    for entry in PATTERNS:
        metadata = entry["metadata"]
        if metadata.get("charset") == "hex":
            size = metadata["length"]
            assert re.fullmatch(entry["pattern"], "a" * size), entry["name"]
            assert not re.fullmatch(entry["pattern"], "a" * (size - 1)), entry["name"]
            assert not re.fullmatch(entry["pattern"], "a" * (size + 1)), entry["name"]


@pytest.mark.parametrize("bits", range(40, 129, 8))
def test_pdf_r3_key_lengths_have_verified_backend_routes(bits):
    value = f"$pdf$2*3*{bits}*-4*1*16*{D32}*32*{D64}*32*{D64}"
    candidate = next(c for c in identify_hash(value) if c.john_format == "pdf")
    assert candidate.hashcat_mode == (10500 if bits == 128 else None)


@pytest.mark.parametrize("prefix", ["2*3*50", "2*3*126", "4*4*48"])
def test_pdf_does_not_infer_backend_for_invalid_key_length(prefix):
    value = f"$pdf${prefix}*-4*1*16*{D32}*32*{D64}*32*{D64}"
    assert not identify_hash(value)
