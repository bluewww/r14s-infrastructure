# Test a configuration change

Use a trusted checkout on sandkasten. The VPS accepts only the reviewed report release.
A Git push never updates the VPS.

## Review a commit

After you edit the health report, update the checksums and review the patch.

```sh
./infra prepare
git diff
git add files/usr/local/lib/r14s-health.py files/usr/local/lib/r14s-7b.py
git add files/usr/local/lib/r14s-7b-baseline.json catalog.json
git diff --cached
```

Commit the reviewed files. Keep passwords, keys, mail and private maps
out of Git. Run `./infra status` for a summary or `./infra diff` for the patch.

Both commands compare the audited commit `aecdb0a` with `HEAD`. They ignore
uncommitted edits. Set `--base REF` and `--target REF` to compare other commits
with the same catalog format. A missing or stale catalog stops the check.

## Rehearse the change

Run `./infra test` from a clean checkout. Use `--base REF` to select another
trusted starting commit. The [lab](../lab/README.md) provisions that revision
and restores the local backups. The test applies the committed health report
and its two generated files. Other managed changes stop the test.

When the managed files match, the test adds a temporary marker to the guest
report and generates matching checksums. Git stays clean.

Each case boots a separate snapshot of the restored disk.

1. Boot again before confirmation and check automatic recovery.
2. Boot again after confirmation and undo the update manually.
3. Install the change, verify delivery while rollback is armed and repeat the update.
4. Apply the change and roll it back twice.
5. Reject the installed change during verification.
6. Drop the SSH client before confirmation and wait for automatic recovery.

Each boot checks SSH, sender aliases, inbound delivery and the other
[recovery checks](verification.md). The lab discards the snapshots after testing.

## Check the VPS

Only use this command when you intend to contact production.

```sh
./infra status --production
```

Enter the sudo password in the terminal. The check compares the live files
and both private Postfix maps with the confirmed release.
It uses the audited commit before deployment or after rollback. File contents stay on the server. Equivalent firewall rules pass.

Exit code 0 means the comparison completed without live drift. A planned Git
change can still appear. Exit code 1 means a live path differs or could not
be checked. Exit code 2 means the comparison failed.

## Install the reporting update

Run this command from a clean checkout after the lab passes.

```sh
./infra deploy --production
```

Only the report files from `fd3faeb` can go live. The update counts fatal
errors from the Postfix master process. It leaves mail and SSH settings alone.
The command checks services, backups and aliases before installation.

Wait for the test subject. Quit and reopen your mail client. Within six
minutes, send one message from `balasr@r14s.ch` to `bluew@r14s.ch`.
Use the exact subject and leave the message in INBOX. The installer checks
the authenticated submission, matching Inbox headers and a fresh TLS IMAP
login. Keep the terminal open until it confirms the update.

## Undo the reporting update

If verification fails, the installer restores the files. If the session
dies, a separate timer restores them within about 20 minutes of installation.
On a new boot, `r14s-deploy-recover.service` checks for an interrupted
update before the reporting jobs. A confirmed update survives reboot.

To restore the three original files after confirmation, run

```sh
./infra rollback --production
```

From a root console on the VPS, the equivalent recovery command is
`/usr/bin/python3 -IB /var/lib/r14s-deploy/transaction.py rollback`.
Recovery stops on an unrelated edit. Inspect the affected files first.

The boot service and root-only helper stay installed after rollback.
They do nothing at boot without a pending transaction. The saved copies
live on the VPS disk. Use the [recovery procedure](recovery.md) if the
VPS cannot boot or the disk is lost.
