# Recovery checks

## Check the repository

Run these commands as an ordinary user from the repository root.
Install Python 3.13, Git, GnuPG and ShellCheck. The workstation tests use
GnuPG and Git with a temporary keyring and synthetic credentials.

```sh
uv venv --offline --python python3.13 .venv
uv pip install --offline --python .venv/bin/python -r requirements.txt -r requirements-dev.txt
./infra check
```

The install uses cached wheels. Recovery uses only `requirements.txt`.
Run `./infra lint` for Ruff, ty and ShellCheck alone. These check local edits
without rewriting managed files. Fix all reported diagnostics before committing.

The check discovers `tests/test_*.py` and includes workstation recovery.
It runs on uncommitted edits without contacting the VPS or opening backups.
The preview stages the [catalog](../catalog.json) twice and checks for
changes on the second run. The tests reject remote inventories, active
network interfaces, altered snapshots, linked disks and partial Maildirs.
Install `qemu-img` to include the disk tests.

[GitHub Actions](../.github/workflows/check.yml) runs the same command on
pushes and pull requests. The hosted runner fetches Git history and installs
dependencies first. It then runs the checks as a regular user in a separate
network namespace. The job needs no deployment credentials or backup access.

## Check deployment packaging

Run `python3 -IB tests/test_packaging.py` in a checkout with full Git history.
The suite builds a temporary commit with the reviewed report and the working
copies of the mail and verification helpers. It decodes each command
without running it.
It compares the report files to the lab plan and the rollback helper to
`f392092`. Both the lab and the deployment package use that revision of
`tools/transaction.py`. The installer checks the saved helper byte for byte.

Run `python3 -IB tests/test_transaction.py` to exercise the controller copy
with temporary files and a simulated timer. The controller distinguishes
a missing receipt, a pending update with a timer, and a confirmed release.
Only the controller copy validates the entire pending record against
the original snapshot before confirmation.

Before changing either pin, compare the pending and confirmed JSON bytes
and test rollback, timeout, and reboot with both versions.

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
