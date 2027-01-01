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
