# Deploy or undo the monitoring script update

Use the checkout on sandkasten with [maintenance.json](../releases/maintenance.json).
A Git push never updates the VPS. Keep the current SSH session open until
the command finishes.

## Check the release offline

Use a clean checkout. The update starts at Phase 9E (`eee6eee`) and installs
six Python scripts and their checksum manifest from `7d075c2`. The [controller](../tools/controller/maintenance.py)
rejects changes to other files or modes. The deployment also checks the
reporting and 9E receipts and the saved 9E rollback program.

```sh
./infra check
./infra status --base eee6eee
./infra release-check
```

With permission to use real backups, run `./infra test` on sandkasten.
The [lab](../lab/README.md#monitoring-rehearsal) uses the same transaction
in a VM with no external network.

After editing `files/`, run `./infra prepare` and review the generated
changes. Commit the configuration first. Pin the reviewed commit and
helper digests in a separate commit. Keep the earlier reporting definition
and its rollback helper intact.

## Install the release

Run `./infra deploy --production`. Enter your sudo password at the prompt.
The installer checks recent backup results and the current configuration.
If a backup is running, wait for it to finish and repeat the command.

The installer saves a standalone recovery program and arms a 20-minute
timer before it replaces any scripts. It checks the snapshot configuration,
service health, mailbox delivery and public ports before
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

Failed verification restores the Phase 9E scripts and manifest. If the
session stops before confirmation, the watchdog restores the files at the
deadline. On an earlier reboot, `r14s-scripts-recover.service` restores them
before the affected services run.

For manual rollback after confirmation, use the same checkout on sandkasten.

```sh
./infra rollback --production
```

If the checkout is unavailable, run this on the VPS as root.

```sh
/usr/bin/python3 -IB /var/lib/r14s-deploy/scripts.py rollback
```

Rollback restores the seven files. It leaves the Phase 9E snapshot filters,
retired disk timer and earlier rollback program alone. It stops on unrelated
edits to these files. To undo Phase 9E itself, first roll back the scripts,
then follow the procedure from `git show 999bd55:docs/changes.md` in a
checkout of that commit. Use the [recovery procedure](recovery.md) if the
disk is lost or the VPS cannot boot.
