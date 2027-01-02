# Recover r14s.ch

**Server down?** Follow [the recovery procedure](docs/recovery.md).
Keep the old disk. Never restore over a live mailbox.

On a [prepared offline replacement](docs/recovery.md#prepare-the-replacement),
run `./recover` as root from the console. It leaves services stopped.
[Check the server before cutover](docs/recovery.md#bring-the-server-online).

On sandkasten, run `./lab/drill` to restore the local backups and test
SSH, mail, aliases and filtering in a disposable VM. See [lab setup](lab/README.md).

After a commit, run `python3 -IB workstation/recovery.py kit` and
[store the new encrypted kit](workstation/README.md) off this machine.

## Which release is running?

Run `./infra version --production` on sandkasten. It reads file hashes over
SSH without sudo. Use `./infra version` for the local checkout or
`./infra version --list` for [release history](docs/changes.md#release-tags).

## Review a change

See [where code runs](docs/verification.md#where-code-runs) before moving helpers.
Run `./infra doctor` to diagnose missing prerequisites.
Run [`./infra check`](docs/verification.md#check-the-repository) to check local edits offline.
Run `./infra diff` to compare commits offline. Run `./infra test` to test
an update and rollback in the isolated VM. From a clean checkout,
run [`./infra release-check`](docs/changes.md#check-the-release-offline)
to verify the approved package offline. See [how to deploy and undo the update](docs/changes.md).
