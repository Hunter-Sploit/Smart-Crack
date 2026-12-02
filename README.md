# SmartCrack

SmartCrack identifies likely password hash formats and gives you candidate `hashcat` and `john` commands. It uses heuristic pattern matching. Scores rank candidates and do not confirm which algorithm produced an input.

> **Authorized use only.** Run this tool only on systems you own or have explicit permission to audit.

## Quick Start

> ðŸ“˜ For a full step-by-step walkthrough, see the [Getting Started Guide](GETTING_STARTED.md).

```bash
# 1. Clone repository
git clone https://github.com/Hunter-Sploit/Smart-Crack.git
cd Smart-Crack

# 2. Automated install (Linux)
./install.sh
source .venv/bin/activate

# 3. Identify a hash (single hash, file, or credential dump)
smartcrack identify '$2b$12$Yzk7dXbKj.0.EKjEpqgvN.8EhY2x3QUBgLhK5E1V0sJl1p7qFRx3u'

# 4. Inspect mixed-format synthetic samples
smartcrack identify example_hashes.txt
```

*Or run directly without activating the virtual environment:*
```bash
./run.sh identify example_hashes.txt
```

## Features

- **Hash identification** - MD5, SHA1, SHA256, bcrypt, Argon2, NTLM, sha512crypt, Kerberos, Cisco, and more
- **Structured format extraction** - Automatically parses Linux `/etc/shadow`, Windows pwdump/SAM dumps, and `user:hash` formats
- **Candidate commands** - Review the input format and installed backend before running a suggested command
- **Zero-friction cracking** - Auto-detects tool (`hashcat` or `john`) and wordlist (`wordlist_sample.txt` or `rockyou.txt`) if omitted
- **Interactive fallback** - Prompts politely if input is omitted rather than erroring out
- **1-Click Installers** - Quick setup scripts (`install.sh`, `install.bat`, `install.ps1`) for Linux, macOS, and Windows
- **Direct CLI entrypoint** - Run `smartcrack` anywhere inside the environment
- **Safe execution** - Argument lists, bounded output, and explicit Hashcat option boundaries
- **Persistent configuration** - Default wordlist and settings saved to `~/.smartcrack/config.json`

## Selected Hash Types

| Type | Hashcat Mode | John Format |
|------|--------------|-------------|
| MD5 | 0 | raw-md5 |
| SHA1 | 100 | raw-sha1 |
| SHA256 | 1400 | raw-sha256 |
| SHA512 | 1700 | raw-sha512 |
| SHA-384 / SHA-224 | 10800 / 1300 | raw-sha384 / raw-sha224 |
| bcrypt | 3200 | bcrypt |
| Argon2 PHC (id/i/d) | 34000 (Hashcat 7+) | argon2 |
| SunMD5 | 3300 (available in Hashcat 8.1) | SunMD5 |
| NTLM / NTLMv2 | 1000 / 5600 | nt / netntlmv2 |
| sha512crypt | 1800 | sha512crypt |
| sha256crypt | 7400 | sha256crypt |
| md5crypt | 500 | md5crypt |
| MySQL 4.1/MySQL 5 | 300 (bare digest) | mysql-sha1 (asterisk form) |
| Oracle H type | 3100 (digest:user) | oracle (O$user#digest) |
| Oracle S type | 112 (digest:salt) | oracle11 (combined hex form) |
| Kerberos TGS etype 23 | 13100 | krb5tgs |
| Kerberos TGS etype 17 / 18 | 19600 / 19700 | krb5tgs-sha1 |
| Cisco Type 8 | 9200 / 40021 (by release) | PBKDF2-HMAC-SHA256 |
| WPA-PBKDF2 (John tagged text) | — | wpapsk |
| Additional formats | See `patterns.json` | Verify against the installed backend |

Patterns are defined in `smartcrack/identifiers/patterns.json`. The
[registry audit](docs/registry-audit.md) records the mode, format, and representation
changes, plus the upstream evidence and validation scope.

## Installation

### Prerequisites
- Python 3.10+
- Hashcat with an OpenCL runtime. On CPU-only Ubuntu Codespaces, PoCL provides the device.
- John the Ripper **Jumbo** with optional extractors on PATH. Ubuntu's John core package may lack `--list=formats`.
- Linux is the development priority. Ubuntu Codespaces is the verified environment. Debian and Kali remain targets for follow-up validation. Windows, macOS, and GPU execution are outside current validation.

### Manual Setup
```bash
git clone https://github.com/Hunter-Sploit/Smart-Crack.git
cd Smart-Crack
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Ubuntu packages for a CPU OpenCL device
sudo apt-get install hashcat pocl-opencl-icd clinfo
# Install John Jumbo separately and verify john --list=formats.
```

## Usage

The Linux installer creates or reuses `.venv` beside `install.sh`. Run `source .venv/bin/activate` to use the installed `smartcrack` command. To uninstall it from that environment, run `.venv/bin/python -m pip uninstall smartcrack`. Keep any backend potfiles or SmartCrack configuration you still need.

The optional Docker image includes CPU OpenCL and Debian's packaged John. Check `smartcrack doctor` inside the image. Debian's John package may lack Jumbo formats, status options, or extractors. Install a verified Jumbo build if your workload needs them. Kali compatibility has not been runtime tested.

### Environment diagnostics

Run `smartcrack doctor` for a read-only environment check or `smartcrack doctor --json` for structured diagnostics. The report covers backend availability, extractor utilities, OpenCL, wordlist status, and configuration/session directory status.

### Candidate selection and dry runs

Identification is heuristic. Interactive terminals allow candidate selection. Non-interactive runs stop when selection is ambiguous. Use `--hashcat-mode` or `--john-format` to explicitly select a verified format.

Preview a redacted plan using `smartcrack crack --dry-run -t hashcat -m 0 -w wordlist_sample.txt HASH`.

Dry runs do not launch cracking workloads, save configuration, or create session records. Archive extraction is skipped during dry runs.

### Identification limits

Identification reads up to 50 records by default. Use `--limit N` to select a limit between 1 and 200. Truncation is reported to stderr, preserving JSON output compatibility.

Use UTF-8 hash text (with or without a BOM). Identification reports each record in order, including duplicates and unknown formats. Recognized account records and NetNTLMv2 or Kerberos inputs use a redacted preview in terminal and JSON output. Plain hash previews can still contain sensitive material. Binary containers and private keys are rejected by `identify`.

### 1. Identify Hashes

```bash
# Single hash (wrap in quotes if it contains '$')
smartcrack identify '$2b$12$Yzk7dXbKj.0.EKjEpqgvN.8EhY2x3QUBgLhK5E1V0sJl1p7qFRx3u'

# Credential dump line (/etc/shadow, pwdump, or user:hash)
smartcrack identify 'root:$6$72820166$U4DVzpcYxgw7MVVDGGvB2/H5lRistD5.Ah4upwENR5UtffLR4X4SxSzfREv8z6wVl0jRFX40/KnYVvK4829kD1:18000:0:99999:7:::'
smartcrack identify 'admin:5f4dcc3b5aa765d61d8327deb882cf99'

# Multiple hashes from file
smartcrack identify hashes.txt

# JSON output for scripting
smartcrack identify hashes.txt --json

# Interactive mode (prompts for hash)
smartcrack identify
```

### 2. Crack Hashes

```bash
# Put only one confirmed format in a backend input file.
# example_hashes.txt is a mixed-format identification fixture.

# Explicit tool choice
smartcrack crack -t hashcat -w wordlist_sample.txt md5-fixture.txt
smartcrack crack -t john -w wordlist_sample.txt md5-fixture.txt

# Brute-force mask attack (Hashcat)
smartcrack crack -m 0 --mask '?d?d?d?d' hash.txt

# Override hashcat mode if needed
python -m smartcrack crack --toolname hashcat --hashcat-mode 0 --wordlist rockyou.txt hash.txt

# Override john format
python -m smartcrack crack --toolname john --john-format raw-md5 --wordlist rockyou.txt hash.txt

# Use saved wordlist
python -m smartcrack crack --toolname hashcat hash.txt

# Brute-force mask attack (hashcat only)
python -m smartcrack crack --toolname hashcat --mask '?a?a?a?a?a?a' hash.txt

# Use a John config file containing a rules section
python -m smartcrack crack --toolname john --rules /path/to/john.conf --wordlist rockyou.txt hash.txt
```

| Option | Required | Description |
|--------|----------|-------------|
| `--toolname`, `-t` | No | `hashcat` or `john`. Omit for automatic selection. |
| `--wordlist`, `-w` | For dictionary mode | Explicit path, configured default, or detected wordlist |
| `--hashcat-mode`, `-m` | No | Override auto-detected hashcat mode |
| `--john-format`, `-f` | No | Override auto-detected john format |
| `--mask` | No | Hashcat mask for brute-force. Omit `--wordlist`. |
| `--rules` | No | John rules section name or path to a John config file containing rules |

For an encrypted ZIP, RAR, 7z, PDF, Office document, or SSH private key you own, pass the file path to `crack`. SmartCrack selects the matching extractor by file signature. `doctor` lists the helpers on PATH. Supported variants depend on the helper output and installed backend. If a file contains mixed formats, separate the records before running a backend.

If `office2john` reports missing `olefile`, install `olefile` in the Python environment used by that helper. For example, run `python -m pip install olefile` in the helper's virtual environment. It is an optional extractor dependency.

### Live execution and cancellation

`smartcrack crack` streams progress as plain lines on stderr in terminals and redirected output. Hashcat uses `--status-json` to report state, progress, recovered and total targets, aggregate speed, elapsed time, and an ETA when those fields are valid. John Jumbo uses `--progress-every` and reports successful guesses, elapsed time, wordlist progress, and speed when its text output includes them. John does not expose a dependable total-target count or ETA through this parser. Short runs can finish before the first periodic update. Missing metrics are omitted.

Press Ctrl+C to interrupt the launched backend process group. SmartCrack gives the group a short grace period before forcibly stopping it. It also stops a run on timeout or output overflow. Individual backend output lines are capped at 1 MiB and both streams together at 64 MiB per run. Temporary hash input and John's temporary recovery directory are cleaned up when the run ends. Live execution uses POSIX pipes and process groups. The target environment is Linux with Hashcat 6.2.6 and John Jumbo builds that advertise the required flags.

Hashcat returns `0` when targets are recovered or already known and `1` on exhaustion. John can return `0` on recovery or exhaustion, so SmartCrack reports the evidence it sees and otherwise labels recovery unconfirmed. Backend errors retain the backend exit code where available. Ctrl+C returns `130`, a SmartCrack timeout returns `124`, and execution setup or output limits return `2`.

SmartCrack displays validated metrics and a final summary. Raw diagnostics, candidate passwords, plaintext recoveries, and backend arguments are omitted. The backend's existing potfile behavior still applies. View recovered plaintext separately through the backend's explicit `--show` workflow using the original authorized input in its supported format. Backend diagnostic logs are disabled, and SmartCrack does not retain restore files. Existing SmartCrack run summaries contain metadata only. Dry-run does not start live execution.

## Architecture

```
smartcrack/
â”œâ”€â”€ cli.py                      # Typer + Rich CLI (identify, config, crack)
â”œâ”€â”€ models.py                   # Shared dataclasses
â”œâ”€â”€ __main__.py                 # Entry point
â”œâ”€â”€ config/
â”‚   â””â”€â”€ settings.py            # Pydantic Settings and JSON config migration
â”œâ”€â”€ detectors/
â”‚   â””â”€â”€ input_detector.py      # Magic bytes + prefix detection
â”œâ”€â”€ extractors/
â”‚   â””â”€â”€ john_extractors.py     # Hash extraction via john tools
â”œâ”€â”€ identifiers/
â”‚   â”œâ”€â”€ hash_identifier.py     # Pattern-based identification
â”‚   â””â”€â”€ patterns.json          # Regex patterns with metadata
â”œâ”€â”€ sessions/
â”‚   â””â”€â”€ store.py               # Atomic JSON session logging
â”œâ”€â”€ utils/
â”‚   â””â”€â”€ subprocess_safe.py     # Secure subprocess handling
```

Tests live in the repository-level `tests/` directory.

Data flow:
```
User Input â†’ Identify â†’ [shows candidates + commands]
                     â†“
               Crack (manual)
                     â†“
          Internal identify â†’ Auto-detect mode/format
                     â†“
          Build command â†’ Execute hashcat/john
                     â†“
          Stream bounded status â†’ Write summary metadata
```

## Testing

Run the following from the project virtual environment in the Linux Codespace.

```bash
# All tests
python -m pytest tests/ -v

# Identifier tests
python -m pytest tests/test_identifier.py tests/test_registry_audit.py -v

# Config/CLI tests
python -m pytest tests/test_cli.py -v

# Type checking
python -m mypy smartcrack

# Linting
python -m ruff check smartcrack tests

# Git whitespace
git diff --check
```

Test files included:
- `example_hashes.txt` - Sample hashes (MD5, SHA1, SHA256, bcrypt, NTLM, etc.)
- `wordlist_sample.txt` - 50 common passwords for testing

## Configuration

Stored at `~/.smartcrack/config.json`:

```json
{
  "default_wordlist": "/path/to/rockyou.txt",
  "wordlists": ["/path/to/rockyou.txt", "/other/list.txt"],
  "preferred_tool": null,
  "timeout_seconds": 3600,
  "session_dir": "~/.smartcrack/sessions"
}
```

Environment variables (prefix `SMARTCRACK_`):
```bash
export SMARTCRACK_DEFAULT_WORDLIST=/path/to/wordlist.txt
export SMARTCRACK_TIMEOUT_SECONDS=7200
```

New session files record the backend, candidate names, input kind, and return code.
They omit input hashes, account names, filenames, wordlists, and command arguments.
The saved configuration still records wordlist paths. Older session records may
contain sensitive values. SmartCrack's CLI leaves those files in place and does not read or migrate them.

## Troubleshooting

| Issue | Fix |
|-------|-----|
| `hashcat: command not found` | Install: `sudo apt-get install hashcat` |
| John has no format catalog | Verify that `john --list=formats` runs from a Jumbo build on PATH. |
| Hash not identified | Check format; try `--json` for raw output |
| Installed backend lacks a mode or label | Check the installed catalog and the registry audit. Use the correct input representation. |
| Permission denied on config | Ensure `~/.smartcrack/` exists |
| Oracle hash not detected | Use the documented `hash:salt` form for Oracle H or S type; legacy Oracle 11g hashes are John-only |

## Roadmap / Limitations

**Current limits:**
- Extractor commands for PDF, ZIP, RAR, 7z, Office, and SSH. Supported variants depend on the helper and backend build.
- For AES ZIP helper records that reference the archive (ZFILE), SmartCrack pins the supplied archive on Linux and converts supported references to inline form. Helper output and the converted payload are each limited to 1 MiB. SmartCrack stops a ZIP helper that exceeds the output cap and reports an error for references that cannot fit. The tested John build requires inline data.
- Text batches skip blank and full-line comment records, normalize each recognized credential record, and collapse exact duplicate payloads before dispatch. Use one confirmed format per batch. Automatic selection uses the first record and checks each remaining unique record against the selected backend format, up to 200 unique records. A verified override skips that heuristic check. Dry-run previews the first record and does not validate the full batch.
- Text input is limited to 1 MiB per line and 16 MiB per scan. Backend preparation also caps text batches at 100,000 records. Split larger input before use. File-backed RAR3 and John PKZIP payloads are unsupported. AES ZIP references are accepted only from the helper processing the original archive.
- No distributed cracking
- No resume for interrupted cracks (session logging only)

**Planned:**
- Resume from session
- Plugin system for custom extractors/identifiers
- More archive format support

## Contributing

Contributions welcome:

1. **New Extractors** - More archive formats
2. **Hash Types** - Extend `patterns.json`
3. **Performance** - Optimize for large hash lists
4. **Documentation** - Examples and guides
5. **Tests** - Integration tests with mocked backends

## License

MIT - See LICENSE file.

## Legal Disclaimer

This tool is for **authorized security testing and education only**. Unauthorized access to computer systems is illegal. You are responsible for:
- Obtaining proper authorization
- Complying with applicable laws
- Using this tool ethically
- Respecting privacy and security

The developers assume no liability for misuse or damage.

## Support

- Open a GitHub Issue
- Check existing issues first
- Provide detailed error messages and reproduction steps

---

**SmartCrack** - Identify hashes, crack responsibly.
