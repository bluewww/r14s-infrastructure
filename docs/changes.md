# Test a configuration change

Use a trusted checkout on sandkasten. Only the lab can apply changes.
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

1. Install the change, verify delivery while rollback is armed and repeat the update.
2. Apply the change and roll it back twice.
3. Reject the installed change during verification.
4. Drop the SSH client before confirmation. Wait for systemd to restore the original files.

Each boot checks SSH, sender aliases, inbound delivery and the other
[recovery checks](verification.md). The rollback record and timer exist only
for the current boot. The lab discards the snapshots after testing.

## Check the VPS

Only use this command when you intend to contact production.

```sh
./infra status --production
```

Enter the sudo password in the terminal. The check compares the live files
and both private Postfix maps with the audited commit. It returns a result
per path. File contents stay on the server. Equivalent firewall rules pass.

Exit code 0 means the comparison completed without live drift. A planned Git
change can still appear. Exit code 1 means a live path differs or could not
be checked. Exit code 2 means the comparison failed.
