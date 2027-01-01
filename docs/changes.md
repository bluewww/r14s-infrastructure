# Test a configuration change

## Test the monitoring cleanup

Run `./infra check` and then `./infra test` on sandkasten. The lab starts
with the approved reporting release. It accepts only the [listed changes](../lab/drill).
The [monitoring rehearsal](../lab/README.md#monitoring-rehearsal) uses the
original recovery files to undo the update.

The monitoring changes have no production installer. The reporting
release check rejects them. Keep the existing disk timer active on the VPS
until the updated monitor, daily review and rollback are ready together.

## Change the health report

Use a trusted checkout on sandkasten. The VPS accepts only the reviewed report release.
A Git push never updates the VPS.

### Review a commit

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

Both commands compare the audited commit in the committed
[release definition](../releases/reporting.json) with `HEAD`. They ignore
uncommitted edits. Set `--base REF` and `--target REF` to compare other commits
with the same catalog format. A missing or stale catalog stops the check.

### Rehearse the report change

Run `./infra test` from a clean checkout. If the managed files match the
approved report, the lab starts at the audited commit. Otherwise it starts
at the approved commit. Use `--base REF` to select another trusted commit.
The [lab](../lab/README.md) provisions that revision
and restores the local backups. The test applies the committed health report
and its two generated files. Other managed changes stop the test.

When the managed files match, the test adds a temporary marker to the guest
report and generates matching checksums. Git stays clean.

Each case boots a separate snapshot of the restored disk.

1. Boot again before confirmation and check automatic recovery.
2. Boot again after confirmation and undo the update manually.
3. Test both mail checks while rollback is armed. Compare all Inbox UIDs
   before and after automatic cleanup. Repeat the update without sending mail.
4. Apply the change and roll it back twice.
5. Check that a rollback file mismatch prevents confirmation.
6. Drop the SSH client before confirmation and wait for automatic recovery.

Each boot checks SSH, sender aliases, inbound delivery and the other
[recovery checks](verification.md). The lab discards the snapshots after testing.

## Check the release offline

Run `./infra release-check` from a clean checkout with full Git history.
It displays the audited and approved commits, the rollback helper revision,
the receipt format and the three managed paths. It builds the local mail,
client mail and verification commands without running them. It needs no
credentials, backups or VM.

The check requires the managed files at `HEAD` to match the approved commit.
Only the health report and its two generated files may differ from the
audited commit. The checker logic must stay the same. You can rehearse a
candidate with `./infra test` before it is approved.

Treat edits to [reporting.json](../releases/reporting.json) as release
decisions. Review the configuration commit and [helper pins](verification.md#check-deployment-packaging)
before committing the definition separately. `./infra prepare` updates
generated checksums only. It never approves a release.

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

Only the approved report files can go live. The update counts fatal
errors from the Postfix master process. It leaves mail and SSH settings alone.
The command checks services, backups and aliases before installation.

Keep the terminal open until the command finishes. No mail client is needed.
For a new update, the server sends one local message from `balasr@r14s.ch`
to `bluew@r14s.ch`. It checks the Inbox copy and DKIM header, removes only
that copy and checks that it is gone. If the message is missing or ambiguous,
the update fails without deleting mail. A delayed copy may arrive later.

Local delivery skips SMTP and IMAP login. To test both with your own client,
add `--client-test`. Reopen your client when prompted and send the message
shown within six minutes. Leave it in INBOX. This mode keeps your message.

The command checks the saved files, recovery helper, boot service and
rollback timer. Repeating a confirmed update checks recovery and public
services again without sending mail.

## Test the installed release

Run `./infra verify --production` to repeat the automatic mail test without
deploying. It requires a confirmed release and a valid rollback record.
It checks both before and after the test. It also checks SSH and public
ports and prints recent delivery counts. It never starts a rollback timer
or applies the saved files.

## Undo the reporting update

If a check fails before confirmation, the installer restores the files. If the session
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

Rollback uses the installed helper even if Git or the release definition is
unavailable. The boot service and root-only helper stay installed after rollback.
They do nothing at boot without a pending transaction. The saved copies
live on the VPS disk. Use the [recovery procedure](recovery.md) if the
VPS cannot boot or the disk is lost.
