# Hash registry audit

Baseline `b887a29` contained 63 regex rules. The Phase 3 registry contained 95
rules, including separate representations and version or subtype rules. These
are detection candidates. A regex match does not establish the origin of a
digest or certify its embedded data.

Validation used the Ubuntu Codespace, CPU OpenCL through PoCL, Hashcat 6.2.6,
and John Jumbo commit `ea6b98c095`. Hashcat 8.1.0 was checked against published
source and examples. It was not installed for runtime validation.

| Compatibility measure | Baseline | Revised |
| --- | --- | --- |
| Unique primary Hashcat IDs listed by installed Hashcat 6.2.6 | 54/55 | 67/69 |
| Hashcat routes in the 8.1.0 upstream examples, with applicable renumbering | 53/55 verbatim; 55/55 when counting the two replacements | 69/69, including documented replacements |
| Unique John selectors in the unfiltered installed catalog | 37/56 | 51/56 |
| Revised John selectors accepted by SmartCrack against installed Jumbo | — | 56/56, with targeted dynamic probes |

The first four counts are availability checks. A listed ID or label does not
establish that the prior mapping pointed to the right algorithm. In particular,
`7300` existed in both Hashcat versions but is IPMI2 RAKP HMAC-SHA1. Hashcat 6.2.6
does not advertise SunMD5 `3300` or Argon2 `34000`. Both remain in the registry
for supported builds. Hashcat 8.1.0 uses `40021` for Cisco Type 8 and `40022` for
Django PBKDF2-SHA256. SmartCrack uses the installed equivalent when it infers a
mode. An explicit `--hashcat-mode` still requests the exact ID.

## Registry decisions

Every baseline rule is accounted for below. Where a column lists more than one
form, each result has its own regex and backend mappings. Omitted mappings
indicate an ambiguous input, a different wire format, or unverified support.

| Baseline rule or family | Verified decision |
| --- | --- |
| sha512crypt, sha256crypt, md5crypt | Modes 1800, 7400, 500 and same-named John selectors. Require complete salt and digest fields and support the SHA-crypt rounds field. |
| Apache MD5 (apr1) | Mode 1600. John `md5crypt` accepts APR1. Accept variable salt length up to eight characters. |
| phpass, phpass (portable) | Mode 400 and John `phpass` for both `$P$` and `$H$`. Keep the distinct tags and constrain the cost character. |
| bcrypt | Mode 3200 and John `bcrypt`. Check cost range and bcrypt alphabet. |
| WPA-PBKDF2 | Recognize John's `$WPAPSK$` text as `wpapsk`. Hashcat 2500 expects a binary hccapx record. Modern Hashcat mode 22000 uses a different text layout outside this audit. |
| SHA (Sun) | Replaced incorrect syntax and label with SunMD5 `$md5…$`, mode 3300 where available, and John `SunMD5`. The John-only alternate rounds syntax and SHA-1 crypt (`$sha1$`, `sha1crypt`) have separate rules. |
| BSDi Crypt, DES crypt | Modes 12400 and 1500. BSDi is 20 characters total with John `bsdicrypt`. DES crypt is 13 characters with John `descrypt` and remains a shape match. |
| PDF | Require full fields. Route supported encryption revisions to 10400, 10500, 10600, or 10700. Mode 10500 requires a 128-bit key. Shorter revision 3 keys retain John `pdf`. |
| ZIP | WinZip AES `$zip2$` uses 13600 and John `zip`. John helper `$pkzip$` uses `pkzip` without assigning a Hashcat subtype from its prefix. |
| RAR | `$rar5$` maps to 13000 and John `rar5`. RAR3-hp maps to 12500 and John `rar`. RAR3-p uses `rar` without guessing a Hashcat compression subtype. |
| 7-Zip | Type 0 maps to 11600 and John `7z`. Additional compressed and truncated forms are retained for John. |
| MS Office, MS Office (old) | Separate 2007, 2010, and 2013 as 9400, 9500, and 9600 with John `office`. Old Office MD5/RC4 and SHA1/RC4 use 9700 and 9800 with `oldoffice`. |
| Kerberos | Legacy `$krb5$` is John `krb5` (3DES). Removed the overbroad prefix fallback and misplaced TGS mode. |
| LDAP SHA1, SSHA1, SSHA256, SSHA512 | Hashcat 101, 111, 1411, and 1711. John uses `raw-sha1`, `salted-sha1`, and `ssha512` for applicable inputs. No direct John selector was verified for LDAP `{SSHA256}`. The similarly named AIX format differs. |
| MySQL 4.1/MySQL 5 | Hashcat 300 accepts a bare 40-hex digest. John `mysql-sha1` expects the leading asterisk. Treat the bare digest as an ambiguous candidate. |
| MSSQL 2000, MSSQL 2012+ | Retain modes 131 and 1731 and John `mssql` / `mssql12`. Correct total lengths to 94 and 142 characters including their prefixes. |
| Oracle 11g (legacy), Oracle 11g S type, Oracle H type | Combined S bytes use John `oracle11`. Hashcat's separated S digest and salt use 112. Hashcat H uses 3100 with `digest:user`. John `oracle` uses `O$user#digest`. Do not reuse a numeric sample username as the entire grammar. |
| Django SHA1 | Mode 124 for `sha1$salt$digest`. The installed John `django` plugin is PBKDF2-SHA256 and rejects this input. |
| LM | Mode 3000 expects a 16-hex half-hash. The tested John build requires `$LM$` on a half-hash. Plain 16 hex is ambiguous. |
| Juniper NetScreen, Juniper IVE | NetScreen mode 22 uses `digest:user`. John `md5ns` uses `user$digest`. IVE retains mode 501. No direct John IVE format was verified. |
| Cisco PIX/ASA | PIX uses mode 2400 and `pix-md5`. ASA uses mode 2410 with a salt suffix. John `asa-md5` has a different wire form and is not advertised for that suffix. |
| MD5, SHA1, SHA256, SHA512, NTLM | Retain 0, 100, 1400, 1700, 1000 and `raw-md5`, `raw-sha1`, `raw-sha256`, `raw-sha512`, `nt`. Show overlapping candidates. An extracted pwdump NT field ranks NTLM first. |
| RIPEMD-160, Whirlpool, GOST R 34.11-94 | Retain 6000, 6100, 6900. John uses `ripemd-160`, `whirlpool`, and `gost`. Whirlpool is 128 hex digits. |
| SHA3-224, 256, 384, 512 | Modes 17300–17600. John uses `dynamic_370`, `dynamic_380`, `dynamic_390`, and `raw-sha3` for these NIST variants. Similar Keccak labels are not interchangeable. |
| NTLMv2 | Mode 5600 and John `netntlmv2`. Require complete challenge, response, and a byte-aligned blob. Do not parse it as pwdump data. |
| MD5, SHA1, SHA256, SHA512 with unknown salt variant | Retain identification without a backend mapping. Digest and salt alone do not establish order or derivation. |
| vBulletin <3.8.5 / >=3.8.5 | Modes 2611 and 2711 for Hashcat layouts. John `dynamic_1007` and `dynamic_2006` use distinct tagged ciphertext. The short and long salt shapes remain candidates. |
| IPB/MyBB | Mode 2811 for the five-character salted form. John `ipb2` uses a tagged form with hex salt. |
| Argon2 | Require PHC parameters, salt, and digest. Retain John `argon2`. Use Hashcat 34000 from the 7.x line onward rather than IPMI mode 7300. |
| SHA-384, SHA-224 | 10800 and 1300 with `raw-sha384` and `raw-sha224`. 1400 is SHA-256. |
| CRC32 | Bare 8 hex is a checksum candidate without a command. Hashcat 11500 uses a seed field and John `crc32` uses a tagged form. |
| Django PBKDF2-SHA256 | Mode 10000 or 40022 in Hashcat 8.1.0. John `django` requires the `$django$*1*` wrapper. |
| Kerberos 5 AS-REP, Kerberos 5 TGS | AS-REP etype 23 uses 18200 and `krb5asrep`. Retain the recognized John AES AS-REP form without assuming its Hashcat representation. TGS etypes 23, 17, and 18 use 13100, 19600, and 19700. John uses `krb5tgs` for RC4 and `krb5tgs-sha1` for AES. |
| Cisco Type 8, Type 9 | Corrected literal separators. Type 8 uses 9200 or 40021 and John `pbkdf2-hmac-sha256`. Type 9 uses 9300 and John `scrypt`. Both John selectors accepted the native test syntax. |
| SSH private key | John helper text starts `$sshng$`. Hashcat 22911, 22921, 22931, 22941, and 22951 depend on the embedded subtype. Keep additional John `ssh` variants without a speculative Hashcat mode. |

## Why the 19 John labels were absent

| Old labels | Classification and replacement |
| --- | --- |
| `apache-md5`, `bsdi`, `sun-md5`, `ripemd160` | Incorrect selector names for the installed Jumbo. Use `md5crypt`, `bsdicrypt`, `SunMD5`, `ripemd-160`. |
| `nsldap`, `nsldaps`, `ldap-sha512` | Algorithm names or informal labels. Use `raw-sha1`, `salted-sha1`, `ssha512` for those exact encodings. |
| `ldap-sha256` | No verified direct selector for the LDAP SSHA-256 wire form. AIX `aix-ssha256` is different. |
| `cisco-pix`, `cisco8`, `cisco9` | Replace with `pix-md5`, `PBKDF2-HMAC-SHA256`, and `scrypt`. ASA has different treatment. |
| `django-sha256` | John `Django` supports its tagged PBKDF2 form. The Hashcat wire form needs the wrapper before it can be used by John. |
| `juniper`, `juniper-ive` | NetScreen has `md5ns` for its native form. No direct IVE support was verified for this Jumbo build. |
| `sha3-224`, `sha3-256`, `sha3-384`, `sha3-512` | Use supported dynamic SHA-3 selectors for 224/256/384 and `Raw-SHA3` for 512. The unfiltered list may show `dynamic_n` as a placeholder. |
| `vbulletin` | No direct selector. Use installed dynamic selectors with their native tagged formats. |

## Runtime and references

- All six extractor command mappings were reviewed. Real Linux smoke fixtures
  exercised encrypted ZIP and an encrypted disposable SSH key. A malformed ZIP
  produced no usable payload. PDF, RAR, 7z, and Office parsing were covered with
  synthetic output records. Archive helpers may require separate interpreters
  or modules, such as Perl's `Compress::Raw::Lzma` for `7z2john.pl`.
- The end-to-end CPU checks used Hashcat MD5 and John SHA-224 with two-entry
  synthetic wordlists. Backend artifacts were isolated from the repository.
  One mode per input file is assumed, and identification remains heuristic.
- Catalog availability does not guarantee backend resources, OpenCL support,
  full parser acceptance, or helper coverage for every variant. Debian, Kali,
  Windows, macOS, and GPU behavior were not tested in this audit.
- Hashcat authoritative sources include the [6.2.6 modules](https://github.com/hashcat/hashcat/tree/v6.2.6/src/modules),
  [8.1.0 examples](https://github.com/hashcat/hashcat/blob/v8.1.0/docs/hashcat-example-hashes.md),
  [SunMD5 module](https://github.com/hashcat/hashcat/blob/v8.1.0/src/modules/module_03300.c),
  [Argon2 introduction](https://github.com/hashcat/hashcat/blob/master/docs/releases_notes_v7.0.0.md),
  [Cisco Type 8 module](https://github.com/hashcat/hashcat/blob/v8.1.0/src/modules/module_40021.c),
  and [Django PBKDF2 module](https://github.com/hashcat/hashcat/blob/v8.1.0/src/modules/module_40022.c).
- John authoritative sources include the [installed Jumbo source revision](https://github.com/openwall/john/tree/ea6b98c095559785903a10d51c47d90aafcc52c8),
  [format and discovery options](https://github.com/openwall/john/blob/bleeding-jumbo/doc/OPTIONS),
  [dynamic format documentation](https://github.com/openwall/john/blob/bleeding-jumbo/doc/DYNAMIC),
  [ZIP helper](https://github.com/openwall/john/blob/bleeding-jumbo/src/zip2john.c),
  and [RAR helper](https://github.com/openwall/john/blob/bleeding-jumbo/src/rar2john.c).
- [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519.html) defines JWT structure.
  SmartCrack recognizes compact signed or unsecured JWT candidates without
  verifying the signature.

## Follow-up validation

- LDAP SHA-1, SSHA-1, SSHA-256, and SSHA-512 now validate canonical Base64
  and decoded digest length. Salted records need at least one decoded byte
  after the digest. A one-byte SSHA-512 salt gives a 65-byte payload and
  88 encoded characters including padding, which the former regex excluded.
  Fixtures exercise one-, two-, and three-byte salts and malformed records.
  The installed Hashcat and John both loaded the generated one-byte SSHA-512
  record. See [RFC 4648, sections 3 and 4](https://www.rfc-editor.org/rfc/rfc4648.html#section-3).
- SHA-512 crypt, SHA-256 crypt, MD5 crypt, and APR1 now allow hyphens and other
  printable salt characters permitted by the crypt record grammar. Salt
  fields keep their existing 16- or 8-character bounds. Field separators,
  prohibited characters, and malformed SHA-crypt rounds fields are rejected.
  The digest alphabet and lengths are unchanged. Generated hyphenated records
  for all four formats loaded in both installed backends. See the
  [SHA-crypt specification](https://www.akkadia.org/drepper/SHA-crypt.txt)
  and [libxcrypt crypt(5)](https://github.com/besser82/libxcrypt/blob/develop/doc/crypt.5).
- Whirlpool's regex matched 128 hex characters while the metadata said 96.
  The corrected metadata matches the 512-bit digest. The remaining raw hex
  lengths have a consistency test. CRC32's compound backend records carry no
  whole-record hex length because they include delimiters and extra fields.
- The [zip2john source at the installed revision](https://github.com/openwall/john/blob/ea6b98c095559785903a10d51c47d90aafcc52c8/src/zip2john.c)
  documents file references (ZFILE) for AES entries above its 16 GiB inline
  threshold. The [installed ZIP decoder's source](https://github.com/openwall/john/blob/ea6b98c095559785903a10d51c47d90aafcc52c8/src/pkzip.c)
  requires inline ciphertext. SmartCrack validates the reference against the
  supplied archive's local header, salt, verifier, byte range, and
  authentication field before converting it. The combined inline payload is
  capped at 1 MiB. On Linux the helper opens the pinned archive through a
  descriptor path when procfs is available. SmartCrack rejects non-regular
  inputs and changes to the archive identity or contents during extraction.
  The ZIP helper is stopped if stdout exceeds 1 MiB. Oversized or malformed
  references fail before a backend is launched. The temporary backend input
  is cleaned up on success or failure.
- A 281-byte real AES-256 ZIP tested the installed helper's inline output. A
  synthetic reference to that same archive normalized to identical bytes.
  The installed John accepted the original inline record and rejected the
  direct file-backed record. The test used a synthetic reference because a
  small archive does not trigger the helper's large-entry branch.
- The PDF compatibility review found that the revision 3 key-length regex
  rejected valid multiples of eight and accepted values such as 50.
  Mode 10500 is now assigned only to 128-bit keys. Adobe documents revision 3
  key lengths in eight-bit increments from 40 to 128, and synthetic parser
  checks showed John loading shorter keys while Hashcat 6.2.6 rejected
  them. See the [Adobe PDF Reference, Table 3.18](https://opensource.adobe.com/dc-acrobat-sdk-docs/pdfstandards/pdfreference1.7old.pdf#page=117)
  and the [Hashcat 6.2.6 mode 10500 decoder](https://github.com/hashcat/hashcat/blob/v6.2.6/src/modules/module_10500.c#L229-L250).
- CPU CLI smokes used two-entry synthetic wordlists and verified Hashcat MD5,
  John SHA-512 crypt with a hyphenated salt, and John AES ZIP after
  normalizing a reference. The temporary backend inputs were removed.
## Phase 4.2 source review

The bundled helper parsers keep inline data and strip the helper's filename and trailing metadata. RAR3-p handling checks the inline flag, method and declared packed length. SSH and 7z handling checks declared ciphertext and salt lengths. OldOffice type 3 may emit an additional 32-byte verification field. SmartCrack preserves it and routes the extended record to John's `oldoffice` format. The plain type 3 mapping is unchanged.

ZIP retains the Phase 3 AES reference checks. SmartCrack rejects file-backed RAR3 and John PKZIP records. A helper can return no records for an unencrypted file, an unsupported variant, or malformed output. A recognized record is a format candidate, and installed backend format catalogs remain the runtime authority.

Source references: [rar2john](https://github.com/openwall/john/blob/bleeding-jumbo/src/rar2john.c), [zip2john](https://github.com/openwall/john/blob/bleeding-jumbo/src/zip2john.c), [7z2john](https://github.com/openwall/john/blob/bleeding-jumbo/run/7z2john.pl), [ssh2john](https://github.com/openwall/john/blob/bleeding-jumbo/run/ssh2john.py), [office2john](https://github.com/openwall/john/blob/bleeding-jumbo/run/office2john.py), and [John OldOffice validation](https://github.com/openwall/john/blob/bleeding-jumbo/src/oldoffice_common_plug.c).

Phase 4.2 parser checks use synthetic fixtures and mocked helper output. Linux integration with real `zip2john` and `ssh2john` output confirmed John CPU recovery on a small ZipCrypto archive and an encrypted Ed25519 key. Hashcat 6.2.6 rejected the Ed25519 record in mode 22921. The registry reserves 22921 for the legacy DES PEM form and routes the extended OpenSSH AES-CTR form to John. [Hashcat mode 22921 decoder](https://github.com/hashcat/hashcat/blob/master/src/modules/module_22921.c).
