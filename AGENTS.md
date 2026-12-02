# SmartCrack contributor guide

## Project overview

SmartCrack is a Python CLI for identifying likely password-hash formats, preparing hash inputs from some files with John the Ripper helper tools, and invoking Hashcat or John for authorized audits. Identification is heuristic: a match or confidence score is a candidate, not proof of an algorithm. Preserve the existing `identify`, `config`, and `crack` workflows and their command-line options unless a deliberate compatibility change is documented.

## Architecture

- `smartcrack/cli.py`: Typer commands, input preparation, backend selection and process invocation.
- `smartcrack/__main__.py`: `python -m smartcrack` entry point; `__init__.py` holds the package version.
- `smartcrack/models.py`: shared dataclasses for detections, extracted hashes, candidates and plans.
- `smartcrack/config/settings.py`: Pydantic Settings and JSON config load/save/migration at `~/.smartcrack/config.json`.
- `smartcrack/detectors/input_detector.py`: file signatures and raw-input heuristics.
- `smartcrack/identifiers/hash_identifier.py` and `identifiers/patterns.json`: ordered regex rules, candidate scoring and display-command construction.
- `smartcrack/extractors/john_extractors.py`: optional `*2john` helper dispatch and output parsing.
- `smartcrack/utils/subprocess_safe.py`: executable lookup and argument-list subprocess wrapper.
- `smartcrack/sessions/store.py`: JSON session records under `~/.smartcrack/sessions`; the current CLI writes records but does not expose resume/history commands.
- `tests/test_identifier.py`, `tests/test_cli.py`: identifier and config tests. CLI invocation regressions also live in `tests/test_reliability.py`.
- `README.md`: user guide; `pyproject.toml` is package/development configuration and `requirements.txt` repeats runtime dependencies.

The repository includes platform installers (`install.sh`, `install.bat`, `install.ps1`), launchers, Docker files, and additional guides (`GETTING_STARTED.md`, `TESTS.md`, `COMPARISON.md`). Preserve these distribution workflows. Check tracked files before documenting capabilities.

## Development setup and checks

Edit all source and documentation in the local Windows checkout. Use Windows for editing, Git, and agent orchestration only. Run SmartCrack, install dependencies, create virtual environments, and run Python tests, Ruff, mypy, backend smoke tests, and package builds exclusively in the existing Linux Codespace. Sync source using Git after approval. Keep application artifacts and disposable workspaces off the Windows checkout.

In the Linux Codespace, activate the project virtual environment and install the development extra (`pip install -e ".[dev]"`) when needed. The package targets Python 3.10 or newer. Run:

```bash
python -m pytest tests/ -q
python -m ruff check smartcrack tests
python -m mypy smartcrack
git diff --check
```

Add focused regression tests for behavior changes. Keep tests isolated from the developer's home config/session data, avoid requiring installed cracking tools for unit tests, and mock subprocesses and executable discovery. Integration checks may be conditional on actual Hashcat/John installations. Report unavailable integrations rather than implying they ran.

## Adding or correcting a hash format

1. Establish the exact input grammar and variants from primary algorithm/application documentation and current upstream Hashcat and John documentation/source. Do not infer a mode or format from digest length alone.
2. Add or correct the narrowest suitable rule in `smartcrack/identifiers/patterns.json`. Use an anchored regex, descriptive name, priority, and truthful metadata. Avoid broad rules that claim one interpretation for ambiguous raw digests or salted layouts.
3. Verify Hashcat mode and John format independently against the current tool's supported modes/formats. These can vary by release/build; a name in the data file is not proof the installed executable supports it.
4. Add representative positive and negative tests, including ambiguous collisions, boundaries and malformed near-matches. Assert candidate ranking and each backend mapping separately.
5. Check that generated examples preserve the required syntax and that actual cracking input is in the backend's expected format. Keep the README's examples and support table synchronized with verified rules.

## Implementing features

- Trace the existing CLI-to-detector/identifier/extractor/backend/session flow before changing it. Reuse shared helpers where they already own the behavior; avoid parallel implementations that can drift.
- Keep command arguments as lists and use `subprocess.run` without a shell. Validate enum-like options and paths, bound file reads and tool output, handle timeouts/nonzero exits, and clean temporary files in `finally` blocks.
- Do not trust hash text, filenames, extractor output, configuration files or subprocess output. Avoid logging plaintext credentials or unnecessary sensitive input; constrain config/session permissions and writes.
- Preserve current command names, flags, output contracts and config migration where practical. If behavior or stored data must change, document migration and compatibility impact.
- Keep runtime dependencies small. Optional external tools should remain optional and be detected with clear errors.

## Coding and documentation conventions

- Follow the existing typed Python style, dataclasses for simple shared records, Pydantic Settings for configuration, Typer for CLI and Rich for terminal presentation. Keep functions focused and errors actionable.
- Keep regex rules/data declarative in `patterns.json`; put detection and execution logic in their existing modules.
- Update README examples, supported-format/mode tables, architecture, options, limitations and test instructions whenever behavior changes. Distinguish detection candidates from confirmed formats and avoid unverified support counts.
- Do not add generated files, virtual environments, caches or cracking outputs to source control.

## Compatibility and future-agent guidance

- Treat the public CLI and existing config keys as compatibility surfaces. Preserve the JSON config migration path and account for users upgrading from prior releases.
- Confirm the actual minimum Python version before changing syntax or metadata; current code and metadata require Python 3.10 or newer.
- Read the relevant source and tests before editing, verify tool-specific options against current upstream documentation, and keep changes scoped to the user's request. Do not implement roadmap ideas unless asked.
- SmartCrack is for hashes and files the user owns or is explicitly authorized to audit. Keep examples and testing within that scope.

## Multi-agent workflow

Before delegating implementation or review, read [ORCHESTRATION.md](ORCHESTRATION.md) for the Codex/OpenCode roles, safe snapshot handoff, and verification requirements.
