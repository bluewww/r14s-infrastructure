# Deploy or undo Phase 9E

Use the checkout on sandkasten with [maintenance.json](../releases/maintenance.json).
A Git push never updates the VPS. Keep the current SSH session open until
the command finishes.

## Check the release offline

Use a clean checkout of the approved release for these commands.
Commit `46b9cfd` contains the Phase 9E definition and matching managed files.
Later script edits belong to a future release. Run `./infra check` to verify
those edits. The release check, deployment and update rehearsal refuse a
checkout whose managed files differ from the pinned configuration.

```sh
./infra check
./infra status --base fd3faeb
./infra release-check
./infra test
```

The release starts at the confirmed reporting commit `fd3faeb`. The
[controller](../tools/controller/maintenance.py) accepts eight changed
files and seven removals. The [lab](../lab/README.md#monitoring-rehearsal)
tests the same transaction in a VM with no external network.

After editing `files/`, run `./infra prepare` and review the generated
changes. Commit the configuration first. Pin the reviewed commit and
helper digests in a separate commit. Keep the earlier reporting definition
and its rollback helper intact.

## Install the release

Run `./infra deploy --production`. Enter your sudo password at the prompt.
The installer checks recent backup results and the current configuration.
If a backup is running, wait for it to finish and repeat the command.

The installer saves a standalone recovery program and arms a 20-minute
timer before it disables the old disk timer. It checks the new snapshot
configuration, service health, mailbox delivery and public ports before
confirmation. It opens a fresh SSH connection. It does not restart SSH or
the mail services.

The mail test submits one message from `balasr@r14s.ch` to
`bluew@r14s.ch`. It checks the DKIM header, deletes the matching test copy
and checks that the copy is gone. An ambiguous or delayed copy may remain.
The production check uses local submission. The VM tests authenticated
submission and delivery to a separate receiver.

A confirmed update survives a reboot. Repeating the deployment checks
the installation without sending another test message.

## Verify the installation

Run `./infra status --production` to compare the active release with Git.
The check includes both private maps and checks that retired files stay
absent. Equivalent firewall rules pass. The check stops on a pending update.

Run `./infra verify --production` to repeat the local mail test and service
checks. This command requires a confirmed installation.

## Roll back

Failed verification restores the original files and disk timer. If the
session stops before confirmation, the watchdog restores the files at the
deadline. On an earlier reboot, `r14s-9e-recover.service` restores them
before the affected services run.

For manual rollback after confirmation, use the same checkout on sandkasten.

```sh
./infra rollback --production
```

If the checkout is unavailable, run this on the VPS as root.

```sh
/usr/bin/python3 -IB /var/lib/r14s-deploy/phase9e.py rollback
```

Rollback restores the 15 paths and the hourly disk timer. It leaves logs,
monitor state, the recovery program and the previous reporting receipt
in place. It stops if a managed file has an unrelated edit.

Existing snapshots rotate on their usual schedule. The new filters skip
stock kernel modules, documentation, translations and two APT index files.
Rollback restores the old filters for future snapshots. It cannot add omitted
files to snapshots already taken. Use the [recovery procedure](recovery.md)
if the disk is lost or the VPS cannot boot.
