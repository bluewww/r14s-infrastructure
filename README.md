# Recover r14s.ch on Debian 12

This private repository builds a stopped copy of the mail server for a recovery drill.
It contains no production inventory. Keep it private. Hostnames, policy, service code
and fingerprints reveal how the server works.

**Start with [the recovery procedure](docs/recovery.md) after a loss.**
For the work completed so far see [verification and limitations](docs/verification.md).
Keep a separate protected copy of this repository with the recovery kit in Phase 8A.2.
A local Git commit alone will not survive the loss of this workstation.

## Check this checkout

From the project directory as an ordinary user, run `./tests/check`. It needs
Python 3.11 or newer for the local helper and the pinned Ansible environment.
If the environment is missing, build it locally with Python 3.13.

```sh
uv venv --python python3.13 .venv
uv pip install --python .venv/bin/python -r requirements.txt
./tests/check
```

The check uses temporary test directories, synthetic mail and the local Ansible
connection. It exercises the configuration twice and expects the three guest
playbooks to refuse this workstation. It needs no network, credentials or sudo
once dependencies are installed.

## What goes where

| Source | Recovery use |
| --- | --- |
| [Package and account inventory](vars/bootstrap.yml) | Direct Debian dependencies, locked users, PAM group, disabled jobs |
| [Reviewed files](files) and [catalog](catalog.json) | Service configuration, firewall, hardening, backup and monitoring programs, timers and modes |
| Full snapshot | Checked alias tables, local update settings, DKIM tables and key, nginx TLS options, three active TLS identities and web content |
| Mail extract | Entire bluew Maildir including UID lists, flags and timestamps, checked default Sieve source |
| Outside this rebuild | Login credentials, provider network and boot files, cron, ACME account and renewal state, live backup access, heartbeats, production activation |

The full extract never supplies a second layer of old messages. Use the selected
mail extract even when it comes from the same full snapshot. Preserve all extracts
until the owner has checked the restored mailbox. The lab copies active certificate
bytes into regular files. Never point Certbot at this layout for renewal.

## Phase 8B guest only

Use a clean disposable **Debian 12 amd64 QEMU/KVM** guest named `r14s-lab`.
Start from a console with working root access. Remove every virtual NIC. The only
interface must be loopback. Check the clock for certificate verification. Use a
fresh base without Exim, etckeeper, preconfigured logins, active firewall, SSH or
mail services. Reserve the IDs in the account inventory. Set the guest timezone
to America/New_York for parity with local timers. Keep the disk encrypted.

Preinstall Debian's `python3-apt`. Prepare matching signed Bookworm APT indexes
and cache all required archives and dependencies in `/var/cache/apt/archives`
before isolation. The install uses APT without downloads, blocks package service
starts and masks package units. Use an independent Python 3.13 runtime built for
the guest with offline wheels for [requirements.txt](requirements.txt).
[Ansible's controller requirements](https://docs.ansible.com/projects/ansible/latest/reference_appendices/release_and_maintenance.html)
differ from its module requirements. Leave `/usr/bin/python3` on Debian's 3.11.
Do not copy the workstation virtual environment into Debian.

Use a clean, trusted checkout owned only by root in the guest. Review the
[runbook](docs/recovery.md) through step 6 first. Mount both extracts read-only
under `/srv/r14s-recovery` owned by root with mode 0700. Keep the VM checkpoint
from before any import. From the project root in the guest console only, using
the prepared wheel directory and Python 3.13 on PATH, run the following in order.

```sh
set -eu
umask 077
python3.13 -m venv .venv
.venv/bin/python -m pip install --no-index --find-links=/opt/wheels -r requirements.txt
export ANSIBLE_HOME="$PWD/.ansible"
export ANSIBLE_CONFIG="$PWD/ansible.cfg"
printf '%s\n' 'disposable offline guest' > /etc/r14s-recovery-lab
.venv/bin/ansible-playbook playbooks/provision.yml
.venv/bin/ansible-playbook playbooks/restore.yml
.venv/bin/ansible-playbook playbooks/verify.yml
```

Use the supplied inventory and whole plays. The guards prevent accidental use
on the wrong machine. A person able to edit or skip tasks can bypass them.
Private tasks hide their output. On failure inspect the guest console privately.
Do not retry a partial mailbox import over an existing mailbox. Revert the guest
checkpoint. On success take a second protected checkpoint and continue at step 7.

## Maintaining the recovery copy

Update this project after a reviewed server change. Compare the new configuration
with the saved version and keep private data out of the diff. Update the Phase 7B
baseline and its independent hash together if a pinned file changes. Review other
changes against the [catalog checker](tools/catalog.py). Update only the affected
catalog entries. Test a clean checkout and record a new recovery revision. A
changed private file needs a new reviewed fingerprint and a matching snapshot.
Never bypass a mismatch just to make a restore pass.
