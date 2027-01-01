# Workstation recovery

The encrypted archive lets you open the backups after a loss. It does not include
mail. You also need either the Swiss repository or the local independent copy.

Run this as bluew from the repository root in a local terminal.

```sh
python3 -IB workstation/recovery.py kit
```

GPG prompts you for a passphrase and handles its validation. Choose a unique one
and keep it somewhere you can reach without this computer or r14s.ch. Follow
GPG's prompts to confirm, then enter it again for the decryption check.
The script checks both repository identities and compares the decrypted data
byte for byte before saving the kit. Old archives stay intact.
Copy the new encrypted file to two independent locations. Keep one offline.
The command can verify extra copies in existing directories on mounted drives.
An unmounted drive must be mounted first. Test recovery from one of these extra
copies on another trusted system using the opening instructions in [RECOVER.txt](RECOVER.txt).
Refresh both copies after changes and retire superseded credentials securely.

## Paths on sandkasten

- `~/.local/share/r14s-recovery/r14s-*.tar.gpg` holds the versioned encrypted kits.
- `~/.local/share/r14s-recovery/repository` is a separate Restic repository.
- `~/.config/r14s-backup/independent-password` unlocks that repository.
- The source password, shared device file and heartbeat URLs remain in their
  original private directories. Only the selected S3 fields are included.
- The kit contains the Git bundle, recovery instructions, IDs and passwords for
  both repositories, the shared S3 credentials and both heartbeat URLs.
  It excludes SSH keys, the Typ24 repository password, Infomaniak login, second
  factors, VM images and installed packages. Plan independent account recovery.

## Operation

The user timer runs near minute 52 of each hour, catching
up at the next active user session. A suspended or logged-out machine may lag.
The service checks for a missing, damaged or stale kit and issues a desktop
notification on failure. It keeps copying even when the kit needs refreshing.
The kit includes all Git refs. Pushing an archived commit does not require
a refresh. The check ignores remote-tracking refs whose commits are already
in local history. It still checks HEAD, local branches, tags, remote-only
commits, checkout cleanliness and credentials. It never fetches from Git.
It cannot see changes present only on the VPS or a disconnected drive.

The copy uses a dedicated pinned Restic executable and reads only the r14s
repository. It skips busy source repositories, never prunes, and preserves
snapshots even after removal at the source. New copies get a structural check.
A full local read runs at least weekly when syncs succeed. A run stops before
copying if the local repository already uses 20 GiB or the disk has 10 GiB or
less free. These are review thresholds. A single copy may exceed them.
Both credentials and the replica are accessible to this user. A compromise
of the workstation could destroy both. The replica does not replace an offline
copy of the data.

From this directory inspect the local state or pause scheduling as needed.

```sh
python3 -IB recovery.py status
systemctl --user list-timers r14s-recovery.timer
journalctl --user -u r14s-recovery.service -n 20 --no-pager
```

To pause, run `systemctl --user disable --now r14s-recovery.timer`.
Let any running copy finish. Resume with `systemctl --user enable --now r14s-recovery.timer`.
The units in this directory use the current checkout path. Reinstall the units
if that changes. Never remove the local password while any replica depends on it.

## Validation

Run `python3 -IB tests/test_workstation.py` from the Git project root. The tests
use synthetic credentials, real GnuPG and a temporary Git history. Run `./tests/check` separately to check the playbooks and lab scripts.
A mail snapshot two hours old triggers a warning. If only the pre-hourly Git
revision is in the kit, synchronization continues with a daily reminder.
Missing or damaged archives and changed credentials still raise failures.
