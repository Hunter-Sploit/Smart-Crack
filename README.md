# SmartCrack

[![Version 0.2.0](https://img.shields.io/badge/version-0.2.0-blue)](CHANGELOG.md)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue)](pyproject.toml)
[![Linux](https://img.shields.io/badge/platform-Linux-lightgrey)](#install-on-linux)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Linux checks](https://github.com/Hunter-Sploit/Smart-Crack/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/Hunter-Sploit/Smart-Crack/actions/workflows/checks.yml?query=branch%3Amain)

SmartCrack is a Linux-first CLI for CTF fixtures and authorized password audits.

## Features

- Identify likely hash formats from individual hashes, text files, and common credential records. Review candidate formats in the terminal or as JSON.
- Run Hashcat or John the Ripper with explicit format selection, a redacted dry run, live progress, and Ctrl+C cancellation.
- Use John helpers to extract hash records from supported encrypted files. Run `doctor` to check backend and helper availability.

## Install on Linux

You need Git, Python 3.10 or later, and Python's `venv` module. On Ubuntu, install `git`, `python3`, and `python3-venv` if needed.

```bash
git clone https://github.com/Hunter-Sploit/Smart-Crack.git
cd Smart-Crack
./install.sh
source .venv/bin/activate
smartcrack doctor
```

Identification works without external tools. For CPU runs with Hashcat on Ubuntu, install `hashcat`, `pocl-opencl-icd`, and `clinfo`. For John runs, install [John the Ripper Jumbo](https://www.openwall.com/john/) and check `john --list=formats`. Distribution packages named `john` can lack Jumbo formats, progress options, and extractors.

The installer uses an editable install. In an existing virtual environment, use `python -m pip install .` for a regular install or `python -m pip uninstall smartcrack` to remove it. From the checkout you can also run `./run.sh identify example_hashes.txt` without activating the environment. The optional Docker image includes CPU OpenCL and Debian's packaged John. Run `docker compose run --rm smartcrack doctor --json` to check the image's available backends and helpers.

## Identify hashes

```bash
smartcrack identify '5f4dcc3b5aa765d61d8327deb882cf99'
smartcrack identify example_hashes.txt --limit 5 --json
```

Identification accepts single hashes, UTF-8 text files, and common credential layouts such as `user:hash`, shadow, and pwdump. Candidates include raw digests, bcrypt and crypt variants, LDAP, application-specific formats, and tagged extractor records. See the [registry audit](docs/registry-audit.md) for format variants and backend mappings.

Scores rank candidates. Verify the format before choosing an algorithm, especially for raw digests that share a length. Quote inputs containing `$` to preserve them in the shell. `identify` reports up to 50 records by default and accepts `--limit` from 1 to 200. Truncation is reported on stderr. Credential records such as NetNTLMv2 and Kerberos use redacted previews. Other hash previews can still contain sensitive data.

## Run a backend

Try this synthetic MD5 fixture from the checkout:

```bash
smartcrack crack --dry-run -t hashcat -m 0 -w wordlist_sample.txt 5f4dcc3b5aa765d61d8327deb882cf99
smartcrack crack -t hashcat -m 0 -w wordlist_sample.txt 5f4dcc3b5aa765d61d8327deb882cf99
smartcrack crack -t john -f raw-md5 -w wordlist_sample.txt 5f4dcc3b5aa765d61d8327deb882cf99
```

- `-t` or `--toolname` selects Hashcat or John. Omit it for automatic backend selection.
- `-m` or `--hashcat-mode` and `-f` or `--john-format` select a verified format. Interactive runs can prompt when several candidates are available. Non-interactive runs require an explicit selector when ambiguous.
- `-w` or `--wordlist` selects a dictionary. For a Hashcat mask, use `--mask` and omit `--wordlist`. John accepts `--rules` with a rules section name or a John config file.
- `--dry-run` previews the first record without running the workload, extracting an archive, or saving settings or a session.

For encrypted ZIP, RAR, 7z, PDF, Office, or SSH key files, pass the file path to `crack`. Supported variants depend on the helper and installed backend. `smartcrack doctor --json` reports available helpers and backends. If `office2john` reports missing `olefile`, install it in the Python environment used by that helper.

Progress and final outcomes go to stderr. Ctrl+C cancels the backend process group. SmartCrack also stops runs on timeout or output overflow and cleans temporary inputs and recovery files. It omits backend arguments, raw diagnostics, and plaintext recoveries from its output. Backends still use their own potfiles. Use the backend's explicit `--show` command with authorized input to view recoveries.

## Configuration

Use `smartcrack config --wordlist "$PWD/wordlist_sample.txt"` to save a default wordlist, `smartcrack config --show` to inspect settings, and `smartcrack config --reset` to restore defaults. Saved settings live in `~/.smartcrack/config.json`. For environment settings such as `SMARTCRACK_TIMEOUT_SECONDS`, see [.env.example](.env.example).

New summaries in `~/.smartcrack/sessions` contain metadata only. Legacy summaries may contain sensitive values. The CLI leaves those files in place.

## Limits

- Use one confirmed format per batch. SmartCrack skips blank lines and full-line comments, normalizes credential records, and deduplicates payloads. Automatic routing checks up to 200 unique records. A verified override applies to the entire batch.
- Text scans are capped at 16 MiB and 1 MiB per line. Backend preparation also caps batches at 100,000 records. File-backed RAR3 and John PKZIP payloads are unsupported. AES ZIP file references are accepted only from the helper processing the original archive and must fit the 1 MiB inline payload limit.
- Live execution targets Linux. Ubuntu 24.04 CPU runs were validated with Hashcat 6.2.6 and John Jumbo. Debian container validation covered installation, identification, and diagnostics. RAR extraction has mock coverage. Kali, Windows, macOS, and GPU execution remain unverified.
- SmartCrack has no resume or distributed execution commands. John may report completion without enough evidence to confirm recovery.

## Development checks

Run application checks on Linux. From an activated project virtual environment, install development tools and build the release artifacts:

```bash
python -m pip install -e '.[dev]' build
python -m pytest tests/ -q
python -m ruff check smartcrack tests
python -m mypy smartcrack
python -m build
git diff --check
```

CI also installs the built wheel into a fresh environment and runs identification outside the checkout. See the [changelog](CHANGELOG.md) for release notes and the [registry audit](docs/registry-audit.md) for format validation.
