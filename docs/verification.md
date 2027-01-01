# Phase 8A.1 verification

The 31 December 2026 audit at 14:06 UTC found 48 matching files on the server.
The full snapshot at 07:30 UTC lacked 11 newer files. Three more had different
sizes. The Git copy covers all 14. For 16 protected paths the audit compared
metadata only. These checks cannot prove the restored keys or mailbox work.

## Provenance

- The catalog contains 67 files. Forty-six match the live Phase 7B baseline.
  The baseline itself has a separate hash from the Phase 8 review.
  The remaining 20 are 19 reviewed host files and one firewall zone generated
  from the approved service list. The zone grants no forwarding or masquerading.
- The two baseline paths supplied privately at restore are Postfix's virtual
  map and sender login map. The helper also checks the fingerprints of
  /etc/aliases, the local update fragment and the default Sieve source.
- The public service files came from reviewed workstation sources and
  allowlisted read-only SSH reads. No setup script from a previous phase
  needs to be replayed. Git does not keep full Unix permissions.
  The catalog restores them, including mode 0700 on the backup program.

## Local checks

Run `./tests/check` in a clean checkout with the pinned environment.
The local run on sandkasten passed all four syntax checks and 12 synthetic
tests. The preview checked all 67 files and changed zero on a second pass.
Two inventory overrides and all three guest plays were refused on the workstation.
The staging tests exercise copies, timestamps, hashes, mode bits, stale mail,
partial Maildirs, extra spool data, symlinks, filter changes and path traversal.
They do not run APT, create users, apply a firewall or contact a mail service.

## What still needs a drill

- A full restore with private data, ownership, package installation, masks,
  certificate validity and local aliases still needs the offline VM. Use
  [the procedure](recovery.md) with a recent compatible pair of snapshots.
- Full backups run daily at 07:30 UTC. Mail runs hourly at minute 15.
  Check the new snapshot at minute 47 after a 30-minute grace period.
  Keep the 48 most recent mail snapshots plus the longer retention periods.
  A failure can still cost roughly an hour of mail even on schedule.
  The Postfix queue is outside these snapshots.
- The existing vmail account at UID 1001 owned the filter directory and has
  no home directory. The guest uses a root-owned filter and compiles it afresh.
  Check LDA delivery, Junk filtering and any use of the legacy maildrop transport
  before deciding whether the account is needed in a replacement.
- Check the clock, certificate expiry and actual mail logins after the offline
  restore. The guest does not renew certificates, submit mail externally,
  provision backup credentials or enable production timers. The original
  server uses New York time for unattended reboots and Swiss time for reports.
- Use the [workstation kit](../workstation/README.md) to store credentials,
  Git history and independent recovery instructions separately. Never publish
  the Git project or place a cleartext recovery kit beside it.
