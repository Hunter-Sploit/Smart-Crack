# Getting started with SmartCrack

Use SmartCrack for CTF fixtures and data you own or have explicit permission to audit. Identification is heuristic. Check the candidate format before choosing a backend mode.

## Install on Linux

SmartCrack requires Python 3.10 or later and `venv`. Ubuntu 24.04 Codespaces was tested with both CPU backends. The Debian 13 container was tested for setup, identification, and diagnostics. Kali, Windows, macOS, and GPU execution remain unverified.

```bash
# Ubuntu prerequisites, if missing
sudo apt-get update
sudo apt-get install git python3 python3-venv

git clone https://github.com/Hunter-Sploit/Smart-Crack.git
cd Smart-Crack
./install.sh
source .venv/bin/activate
smartcrack doctor
```

You can also run `./run.sh identify example_hashes.txt` from the checkout. Identification works without Hashcat or John. For Hashcat on an Ubuntu CPU, install `hashcat`, `pocl-opencl-icd`, and `clinfo`. For John workloads, install [John the Ripper Jumbo](https://www.openwall.com/john/) and verify `john --list=formats`. Distro packages named `john` can lack Jumbo features. `smartcrack doctor --json` reports which backends and helpers are visible on PATH.

## Identify and run a synthetic fixture

Run these examples from the checkout. Quote hashes that contain `$` so the shell preserves them. `example_hashes.txt` contains mixed formats for identification. Use a separate file with one confirmed format for a backend workload.

```bash
smartcrack identify 'admin:5f4dcc3b5aa765d61d8327deb882cf99'
smartcrack identify example_hashes.txt --limit 5 --json

printf '%s\n' 5f4dcc3b5aa765d61d8327deb882cf99 > md5-fixture.txt
smartcrack crack --dry-run -t hashcat -m 0 -w wordlist_sample.txt md5-fixture.txt
smartcrack crack -t hashcat -m 0 -w wordlist_sample.txt md5-fixture.txt
# Or use John Jumbo for the same fixture
smartcrack crack -t john -f raw-md5 -w wordlist_sample.txt md5-fixture.txt
```

Dry-run previews the first record without starting a workload. Specify `--hashcat-mode` or `--john-format` when candidate selection is ambiguous. With Hashcat `--mask`, omit `--wordlist`. Progress and completion summaries go to stderr, and Ctrl+C cancels the run.

SmartCrack omits plaintext recoveries from progress. For this fixture, use the corresponding backend's explicit result command if you need to view them:

```bash
hashcat --logfile-disable -m 0 --show md5-fixture.txt
john --show --format=raw-md5 md5-fixture.txt
```

## Encrypted files and troubleshooting

- Pass the path of an authorized ZIP, RAR, 7z, PDF, Office document, or SSH private key to `smartcrack crack`. Run `doctor` to check for the matching helper. Supported variants depend on the helper and backend. RAR parsing has mock coverage, but real RAR extraction was not validated for v0.2.0.
- If `office2john` reports missing `olefile`, install it in the helper's Python environment. It is optional for SmartCrack itself.
- If an automatic choice is ambiguous or the installed backend lacks a format, check `identify`, `doctor`, and the [registry audit](docs/registry-audit.md). Use an explicit selector only after confirming the representation.
- To save a readable wordlist, run `smartcrack config --wordlist "$PWD/wordlist_sample.txt"` from the checkout. `smartcrack config --show` displays the current configuration.
- To uninstall the package from this checkout's environment, run `.venv/bin/python -m pip uninstall smartcrack`. Backend tools, their result stores, and your SmartCrack configuration are separate.
