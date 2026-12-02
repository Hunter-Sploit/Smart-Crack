# Changelog

## 0.2.0

SmartCrack is a Linux-first CLI for CTF fixtures and authorized password audits.

- **Linux setup and packaging.** Fixed installation and launcher behavior from other working directories. Verified wheel and source builds, clean wheel installation, and identification without external backends. Added `doctor` and JSON diagnostics.
- **Identification and compatibility.** Corrected known hash patterns and backend mappings. Ambiguous results remain candidates and can be resolved with explicit Hashcat modes or John formats.
- **Input and extraction.** Added bounded text input, per-record normalization, deduplication, mixed batch checks, and redacted credential previews. Improved John helper parsing, error messages, and AES ZIP reference handling.
- **Live execution.** Added progress on stderr, a redacted dry-run preview, backend-specific recovery and exhaustion summaries, and bounded cancellation, timeout, and cleanup. Plaintext recovery remains an explicit backend action.
- **Performance and CI.** Deferred configuration imports from identification and help. In the Codespace, median help startup fell from 358 ms to 211 ms and JSON identification from 311 ms to 246 ms over nine runs. Linux CI checks Python 3.10 and 3.14 with pytest, Ruff, mypy, and package builds.

Ubuntu 24.04 CPU runs were validated with Hashcat 6.2.6 and John Jumbo. Real ZIP, 7z, PDF, Office, and SSH fixtures passed through their helpers. RAR was covered by mocked parser tests. Debian 13 container validation covered installation, identification, and diagnostics. Kali, Windows, macOS, and GPU execution remain unverified.
