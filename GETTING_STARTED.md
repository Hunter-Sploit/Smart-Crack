# Getting started

Follow the [Linux setup](README.md#install-on-linux), then run these commands from the checkout. Use the included fixtures or inputs you have permission to audit.

1. Check the environment with `smartcrack doctor`. For John, confirm that `john --list=formats` is available from a Jumbo build.
2. Run `smartcrack identify example_hashes.txt --limit 5` to see candidate names and selectors. This fixture mixes formats. Use a single-format input for the backend.
3. Follow the [synthetic MD5 example](README.md#run-a-backend) to preview and run a single record. If routing is ambiguous, confirm the format before passing `-m` or `-f`. The [registry audit](docs/registry-audit.md) explains mapping decisions.

To inspect the fixture's recovery in the backend potfile, save the synthetic hash and use the corresponding backend:

```bash
printf '%s\n' 5f4dcc3b5aa765d61d8327deb882cf99 > md5-fixture.txt
hashcat --logfile-disable -m 0 --show md5-fixture.txt
john --show --format=raw-md5 md5-fixture.txt
```

Run `./run.sh identify example_hashes.txt` if you prefer to use the checkout's environment without activating it.
