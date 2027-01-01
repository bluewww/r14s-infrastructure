# Build a clean Debian 12 checkpoint

Skip this step if sandkasten already has a verified checkpoint.
Run as bluew on sandkasten. The build needs KVM, 4 GiB of guest RAM,
encrypted storage and a clean Git checkout. Keep the serial console private.
It logs in as guest root. Never give this VM a network adapter.

## Prepare the workstation

Install Bash, Git, QEMU for x86_64, qemu-img, xorriso, Python 3.13, uv,
GnuPG with gpgv, OpenSSL, curl, cpio, gzip, util-linux and GNU coreutils.
From the repository root, prepare the controller and a private media directory.

```sh
uv venv --python python3.13 .venv
uv pip install --python .venv/bin/python -r requirements.txt
umask 077
mkdir -p ~/.local/share/r14s-lab/media/debkeys
```

Place the following files in `~/.local/share/r14s-lab/media`.
The build refuses a lab directory that contains anything besides `media`.

* Copy `debian-12.15.0-amd64-netinst.iso`, `SHA512SUMS` and `SHA512SUMS.sign`
  from the [Debian archive](https://cdimage.debian.org/cdimage/archive/12.15.0/amd64/iso-cd/).
* Export the [Debian CD signing key](https://www.debian.org/CD/verify)
  as a binary keyring named `cd.gpg`. Verify fingerprint
  `DF9B9C49EAA9298432589D76DA87E80D6294BE9B`.
* Copy a trusted Debian archive keyring with the Bookworm and Bookworm
  security signing keys to `debkeys/archive.gpg`.
* Supply `python.tar`, a relocatable CPython 3.13 build for Debian 12 amd64.
  Match the workstation patch version. Include `bin/python3.13`, `venv`
  and `ensurepip` under the archive root. The guest unpacks it in `/opt/python`.
  Record the SHA256 digest when you verify the build.

## Build the checkpoint

Replace `SHA256_OF_PYTHON_TAR` with the verified digest.
The workstation downloads Debian indexes, packages and pinned PyPI wheels.
The guest reads local ISO images. It never downloads packages.

```sh
./lab/base/build SHA256_OF_PYTHON_TAR
```

The build verifies the ISO, installs Debian, resolves packages in the guest
and checks archive hashes against signed indexes. It copies the committed
playbooks into `/opt/rebuild`. It creates a standalone, read-only
`checkpoint.qcow2` and `checkpoint.sha256` in the lab directory.
Use the checkpoint only after the build exits successfully.
If a step fails, check `logs/` and keep the failed lab separate.
A new Debian package version can change the result. Recheck package versions
against the backup before recovery.

To repeat the two final tests on disposable copies, run these commands in order.

```sh
./lab/base/run-stage verify
./lab/base/run-stage smoke
```

The first test checks the boot, service masks and package cache.
The second runs provisioning offline. Both use the checkout saved in the
checkpoint. Neither test imports mail or credentials.
