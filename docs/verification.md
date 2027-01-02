# Recovery checks

## Check the repository

Run these commands as an ordinary user from the repository root.
Run `./infra doctor` to check for missing tools, local release history and
mismatched package versions. It reports all setup issues it finds and exits
with status 1 if a required check fails. It never installs packages or fetches
Git objects. Missing `qemu-img` skips the optional disk tests.

Install Python 3.13, Git, GnuPG and ShellCheck. The workstation tests use
GnuPG and Git with a temporary keyring and synthetic credentials.

```sh
uv venv --offline --python python3.13 .venv
uv pip install --offline --python .venv/bin/python -r requirements.txt -r requirements-dev.txt
./infra check
```

The install uses cached wheels. Recovery uses only `requirements.txt`.
Run `./infra lint` for Ruff, Python import checks, ty and ShellCheck.
Both commands show failure details by default. Run `./infra lint --verbose`
or `./infra check --verbose` to see output from successful steps too.
Neither command rewrites managed files. Fix all new diagnostics before committing.

Ruff and ty check Python under `files/` against the server's Python 3.11.
The [known findings](../tests/managed-diagnostics.json) apply only to the
listed script versions, tools, rules, lines and columns. The checker ignores
the generated manifest digest when it identifies the daily review script.
Run `./infra lint --verbose` to see the known findings. When a script changes,
fix its findings and remove its entry. Review the new script in a separate
release before deployment.

Ansible Core 2.20.12 imports deprecated DSA types from cryptography 51.0.1
even for local checks. The check runner filters that import warning only.
Use `PYTHONWARNINGS=default ./infra check --verbose` to see it. When an
upgrade clears the warning, remove the filter and the test that reproduces it.

The check discovers `tests/test_*.py` and includes workstation recovery.
It runs on uncommitted edits without contacting the VPS or opening backups.
The preview stages the [catalog](../catalog.json) twice and checks for
changes on the second run. The tests reject remote inventories, active
network interfaces, altered snapshots, linked disks and partial Maildirs.

[GitHub Actions](../.github/workflows/check.yml) runs the same command on
pushes and pull requests. The hosted runner fetches Git history and installs
dependencies first. It then runs the checks as a regular user in a separate
network namespace. The job needs no deployment credentials or backup access.

## Where code runs

| Location | Role |
| --- | --- |
| `tools/catalog.py` | Shared inventory and checksums. Uses only the standard library. |
| `tools/recover.py` | Offline recovery. Imports the catalog directly from the recovery archive. |
| `tools/controller/` | Compare commits, prepare packages and handle transport on the workstation. |
| `tools/deployment/` | Standalone helpers included in the reporting package. |
| `lab/controller/` | Select snapshots and drive the VM on the workstation. |
| `lab/guest/` | Scripts and templates installed by the drill. |
| `lab/compare.py` | Compute the same mailbox inventory on both sides. |

The [import rules](../tests/check_imports.py) check Python import statements
in `infra`, `tools/`, `lab/` and `workstation/`, including imports inside
functions. They cannot see code loaded from strings. The [boundary tests](../tests/test_boundaries.py)
also inspect the generated probes and the pinned rollback helper.

Both lab archive builders use [recovery.paths](../lab/controller/recovery.paths).
Only the catalog and recovery script travel from `tools/` to the recovery
checkout. Keep their paths stable so the drill can provision the audited
commit. Rehearsal sends the reviewed deployment helpers separately.

## Check deployment packaging

The [maintenance definition](../releases/maintenance.json) pins the
configuration commit and the rollout and backup history helpers. The lab
and production use the same files, transaction and rollback program with
different host checks.

The controller records the mode, original text and replacement text in a tuple.
A removal has no replacement. Both the VM and production use JSON arrays for
these changes. The [rollout stub](../tools/deployment/rollout.pyi)
describes the pinned helper for type checking and stays off the server.

The production preflight also requires journal evidence of successful backups.
Before the first scheduled weekly jobs,
it accepts the verified initial backup. A missed due run stops deployment.

The following checks also cover the previous reporting release.
The [reporting definition](../releases/reporting.json) pins full Git commit
IDs and SHA-256 digests. Both packaging and rehearsal read `tools/transaction.py`
from the rollback commit and the other three helpers from `tools/deployment/`
at `HEAD`. `controller_sha256` covers `tools/controller/transaction.py` at `HEAD` only.
The order of `paths` matters because the installer uses positional indexes.

Run `./infra check` while editing in a checkout with full Git history.
It includes these tests.

- `python3 -IB tests/test_definition.py` checks the definition and rejects
  changes to the file list or receipt format.
- `python3 -IB tests/test_packaging.py` makes a temporary commit using the
  approved configuration, working definition and working helpers. It decodes
  all three commands and compares the packaged files to Git. It also checks
  the helper bytes prepared for the guest.
- `python3 -IB tests/test_transaction.py` runs the digest-checked rollback
  helper with temporary files and a simulated timer. The controller reads
  and rewrites its pending and confirmed receipts byte for byte. The helper
  then restores the originals. Format 1 names the existing JSON layout.
  No version field is added to the saved receipt.

Only the controller validates the entire pending record against the original
snapshot before confirmation. Before changing either transaction pin, test
rollback, timeout and reboot with both versions. The installer compares the
saved helper byte for byte, so a different helper needs a recovery plan for
existing installations.

After committing, [check the release offline](changes.md#check-the-release-offline).

## Check a restore

Run [the offline drill](../lab/README.md). Use these checks again before
cutover on a private network. Keep test credentials out of a real deployment.

| Check | Expected result |
| --- | --- |
| Package services | Services stay masked until the test boot. No enabled custom jobs. |
| Maildir | File names, bytes, modification times, permissions and owners match. Five folders have UID lists. |
| Login | SSH key, SFTP and sudo work for bluew. Root and SSH passwords fail. |
| IMAP | TLS on 993 and STARTTLS on 143. Read old and new mail. |
| SMTP | Port 25 accepts the primary address and all 15 aliases. No AUTH, relay or local sender spoofing. |
| Submission | Ports 465 and 587 require login. Both accept the primary sender and all four sender aliases. |
| Sender policy | Port 587 rejects a mismatch. Port 465 logs a warning. Both probes stop before DATA. |
| Delivery | Each submission reaches Inbox and the test receiver. Sender headers and envelopes agree. The queue empties. |
| Signing | All received copies use TLS and pass DKIM. A changed message fails. No client IP appears in outgoing headers. |
| Filtering | Clean mail reaches Inbox. The spam sample reaches Junk. No filter permission errors. |
| Web | HTTP routing, HTTPS certificates, security headers and the MTA-STS policy match. |
| Firewall | Only expected ports listen. The client cannot reach SpamAssassin or OpenDKIM. Five Fail2ban jails are active. |

The drill generates its own DNS records and uses the public key derived
from the restored signing key. Check the published selector separately.
The drill cannot test provider routing, external inbox placement, production
passwords, ACME renewal, backup uploads or monitoring callbacks.

## Recovery inputs

Git supplies the reviewed configuration, service scripts and modes.
The full backup supplies private maps, signing keys, TLS files and web content.
The mail backup supplies the Maildir and default Sieve source. The live
Postfix queue is outside both backups.

After a server change, compare the intended files with the catalog.
Review each changed checksum. Keep private maps, keys, backup extracts,
images and logs outside Git. Update the service baseline and its pinned
hash together. Repeat the checks and refresh the [encrypted kit](../workstation/README.md).

## Update the file checks

Review every change under `files/` first. Keep secrets outside this tree.
Run `python3 -IB tools/catalog.py --refresh`, inspect the Git diff and run
`./infra check`. Deploy the checker and its manifest together.

The daily check compares ownership, mode and contents with the catalog.
The public firewall zone is compared by service names. Extra rules fail.
The checker verifies the manifest before loading it. The manifest hashes
the checker with its embedded digest set to zeros to avoid a circular hash.
Git records the exact bytes of both files. Keep an independent copy of Git.
These checks detect drift. Root can change both files.

## Check renewal after restoring Certbot

Use the deploy hooks under `/etc/letsencrypt/renewal-hooks/deploy/`.
Keep the global configuration and apex certificate free of reload commands.
The mail and MTA-STS renewal files refer to the absolute paths of
`r14s-mail` and `r14s-mta-sts` respectively. Certbot skips an identical
directory hook that already ran. Remove old inline reloads when recovering
an older backup.

Run `certbot renew --dry-run` on the online server. Check all three names.
The dry run skips deploy hooks. After a real renewal, compare the served
certificates on SMTP, IMAP and HTTPS with the files on disk.
