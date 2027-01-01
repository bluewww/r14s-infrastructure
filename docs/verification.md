# Recovery checks

## Check the repository

Run these commands as an ordinary user from the repository root.
Use Python 3.13 for the Ansible controller. The workstation tests use
GnuPG and Git with a temporary keyring and synthetic credentials.

```sh
uv venv --python python3.13 .venv
uv pip install --python .venv/bin/python -r requirements.txt
./tests/check
python3 -IB tests/test_workstation.py
```

The preview stages the [catalog](../catalog.json) twice and checks for
changes on the second run. The tests reject remote inventories, active
network interfaces, altered snapshots, linked disks and partial Maildirs.
Install `qemu-img` to include the disk tests.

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
