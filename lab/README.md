# Test a restore on sandkasten

Run as bluew from a clean checkout. You need KVM, the
[Debian checkpoint](base/README.md) and the [local replica](../workstation/README.md).
Keep the lab on encrypted storage. The VM has an automatic root console.
Never connect it to a network.

```sh
./lab/drill
```

The drill creates a temporary disk from the checkpoint. It provisions the
committed configuration and reads the latest verified copy from local Restic.
The full snapshot must be less than 30 hours old. The mail snapshot must be
less than two hours old. If the full snapshot has newer mail, the drill uses it.
The import uses a private directory on tmpfs and a read-only transfer disk.

After a reboot without the transfer disk, a client and SMTP receiver run
inside the guest. The test uses a temporary SSH key, password and private DNS.
It checks the mailbox, login, TLS, alias delivery, DKIM, spam filtering,
the firewall and Fail2ban. See [test coverage](../docs/verification.md).

Expect `Drill passed. Temporary disks removed.` Logs under
`~/.local/share/r14s-lab/logs/` contain stage results. Use
`./lab/drill --provision-only` to stop before reading the backup.

If a copy is in progress, wait for it to finish. If the local snapshots
are stale, check `systemctl --user status r14s-recovery.service`.
After an interrupted run, treat any remaining temporary disks as private.

## Monitoring rehearsal

Run `./infra test` from the maintenance checkout. The VM starts with the
Phase 9E files and a real local backup. The production receipts stay on
the VPS. Each case uses a separate disk.

| Case | Expected result |
| --- | --- |
| Update | The new scripts load and the collector and kernel checks pass. |
| Reboot before confirmation | The boot service restores the Phase 9E files. |
| Reboot after confirmation | The change survives. Manual rollback works twice. |
| Timeout | The timer restores the Phase 9E files without the installer. |

The old hourly disk timer must stay absent. The update runs rsnapshot
against a synthetic tree and verifies the filters, hard links, permissions
and restored file contents across daily and weekly rotations.

Each case tests SSH and delivery through the local mail peer. The update
also tests real local mail submission under the host monitor's restrictions.
The VM supplies disk readings and timestamps for masked APT timers.
It has no Better Stack credentials or external network access.

The host check warns at 85% disk or inode use and escalates at 90%.
It sends one recovery message when both fall below 85%. It remembers
the highest warning level until recovery. Failed submissions retry.
The weekly report flags usage at 75%. The daily review tracks growth.

The backup heartbeat also checks maintenance jobs. Its journal identifies
overdue services. Restore check failures belong to the backup heartbeat.
