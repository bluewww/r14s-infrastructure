# Recover the r14s.ch mail server

Phase 8A.1 ends with the local checks in the [README](../README.md).
Use this procedure later for the Phase 8B rehearsal or an authorized recovery.
The playbooks leave services stopped. Keep the console open throughout.

1. **Choose a safe recovery time.** Record the incident time in UTC.
   If you suspect compromise, use a snapshot from before the first possible intrusion.
   Preserve the old disk and any surviving queue for separate review.
   Record the last mail you can recover and the gap to the outage.
   Do not assume a live filesystem backup captured every delivery.

2. **Verify access on a trusted recovery workstation.** Use the shared Swiss Backup
   S3 credentials, restic password file, and trusted repository ID.
   Phase 8A.2 covers independent credential recovery and backup frequency.
   Stop if any item is missing. Never put secrets or extracts in Git.
   Use a private root shell with tracing off and `umask 077`.
   Export `RESTIC_PASSWORD_FILE` and supply S3 access through the private environment.
   Wait for repository maintenance to finish before reading without locks.

   ```sh
   export RESTIC_REPOSITORY=s3:https://s3.swiss-backup02.infomaniak.com/default/r14s/server
   recovery_restic() {
       restic --no-cache --no-lock -o s3.bucket-lookup=path "$@"
   }
   pin="a042c0d7aa203f1ad6e0a7583086f11e20d0f36cdd2f9b8fa2ad04e941816c27"
   read_id='import json, sys; print(json.load(sys.stdin)["id"], end="")'
   got=$(recovery_restic cat config | python3 -c "$read_id" | sha256sum)
   test "${got%% *}" = "$pin" || exit 1
   ```

   This checks the repository ID against the SHA-256 recorded in the audit.
   Compare against the independent recovery kit too once it exists.
   Never initialize, unlock, forget, or prune the repository during recovery.

3. **Select two sources.** Run `recovery_restic snapshots --host r14s.ch --json`.
   Check the host, tags, times, and paths. Record the full IDs and UTC times.
   Set `FULL_ID` to the newest safe `full` snapshot. Set `MAIL_ID` to the newest
   compatible safe `mail` snapshot. If the full copy has newer mail or no separate
   mail copy is usable, run `MAIL_ID=$FULL_ID`. Check account changes between dates.
   The snapshot host is the domain. The original system hostname was `trashbox`.

4. **Extract once into empty directories.** Mount encrypted storage at
   `/srv/r14s-recovery` with root-only access. Allow space for both extracts
   and the restored server.

   ```sh
   set -e
   cd /srv/r14s-recovery
   mkdir -m 700 full mail
   recovery_restic restore "${FULL_ID:?}" --verify --target "$PWD/full"
   recovery_restic restore "${MAIL_ID:?}" --verify --target "$PWD/mail" \
       --include /home --include /var/mail --include /var/lib/dovecot
   ```

   Follow [restic 0.14 restore guidance](https://restic.readthedocs.io/en/v0.14.0/050_restore.html).
   Stop on warnings or missing roots. Retry in fresh directories.
   Keep both trees read-only in the VM at the same paths. Preserve numeric owners,
   modes, and symlinks. Leave repository credentials on the workstation.

5. **Check the inventory.** Read `packages`, `manual`, and `services` under
   `full/var/lib/r14s-backup/inventory`. Compare installed versions, manual
   packages, and enabled units with the intended build. Resolve missing packages
   offline. Never overwrite the new package database or enable every saved unit.
   The audited full snapshot of 31 December 2026 at 07:30 UTC predates Phase 7B.
   The Git catalog supplies the newer review, restore and checksum jobs.
   Check that all offline packages are available before proceeding.

6. **Prepare a clean Debian 12 VM.** Use a disposable disk and a console.
   Disconnect external interfaces at the hypervisor. Block outbound traffic
   and provide packages offline. Keep cron, timers, and package service starts
   blocked. Take a clean checkpoint. Follow the README with the local inventory.
   Stop on any failure. Revert the disposable disk before retrying.

7. **Check the restore boundaries before starting anything.** Use `full` for
   private maps, web content, certificates, and DKIM. Git supplies service files.
   Keep the new machine ID, boot files, mounts, and network settings.
   Review home files, login keys, account hashes, and cron entries separately.
   Never copy all of `/etc` or execute unreviewed backup scripts.
   Check the five Maildir folders from `mail` and the recompiled Sieve filter.
   The playbooks stop on additional mailboxes or a nonempty spool. Review other
   Dovecot state privately. Keep the original extracts for comparison.
   Check ownership against the saved accounts, including `bluew` at UID and GID
   1000 and `dmarc` at 1002. Resolve the extra regular account before release.
   Compare Maildir counts and sizes in `/home/bluew/Mail/Inbox` and its source.
   The Postfix queue, ban database, monitor history, and timer state are outside
   the backup. Never replay an old queue without checking for duplicate delivery.

8. **Validate access and configuration.** Use an isolated test client with private
   DNS on a sealed test network only after the offline checks finish. Supply
   forward and reverse records for the client, its HELO name and the test domains.
   Verify no default route or upstream DNS exists. In a drill, give `bluew` a temporary
   SSH public key and a disposable PAM password. Unmask only each service under test.
   Run `visudo -c`, `sshd -t`, and `sshd -T`. Check the host fingerprint at the
   console. Start firewalld, then SSH. Test a fresh key login as `bluew` and
   `sudo -v`. Reject root, password, and keyboard-interactive SSH logins.
   Check the certificate chains, expiry, matching keys and saved renewal hooks for
   `r14s.ch`, `mail.r14s.ch`, and `mta-sts.r14s.ch`.
   Run `nginx -t`, `doveconf -n`, `opendkim -n`, and `postfix check` privately.
   Confirm the rebuilt hash tables for aliases and virtual addresses.
   Keep `login_maps.pcre` as text. Review the saved Sieve source before delivery.
   Compare the signing key to the public selector using the sealed DNS copy.

9. **Test local delivery.** Start rsyslog, nginx, spamd, OpenDKIM, Dovecot, Postfix,
   then Fail2ban. Check `postfix@-`, the signing and auth sockets, and all four
   jails for sshd, postfix, postfix-sasl, and dovecot. Check `ss -lntup` and
   firewall rules. Expect public TCP ports 22, 25, 80, 143, 443, 465, 587, and 993.
   Query each alias with `postmap -q "$address" hash:/etc/postfix/virtual`.
   Expect 15 incoming aliases for `bluew`. Query the same addresses with
   `postmap -q "$address" pcre:/etc/postfix/login_maps.pcre`. Expect exactly four
   authorized aliases including `balasr@r14s.ch`, plus the primary `bluew@r14s.ch`.
   Test STARTTLS on 25, 587, and 143 and implicit TLS on 465 and 993.
   Require AUTH on encrypted submission. Never offer AUTH on port 25.
   From an untrusted client, check that SMTP accepts the primary and role addresses
   and refuses unauthenticated relay. End probes with RSET before DATA.
   On 587 check rejection of an unauthorized sender. On 465 the reviewed policy
   requires login and uses [Postfix warning mode](https://www.postfix.org/postconf.5.html#warn_if_reject)
   for an authenticated sender mismatch.
   Submit a unique message from each allowed alias to the primary address. Read it and older mail over IMAP. Check the queue.
   **End the rehearsal here.** Record elapsed time and results privately.
   Keep the VM offline. External delivery and renewal remain untested.

10. **Prepare a real cutover only.** Confirm provider console access, inbound and
    outbound TCP 25, and control of reverse DNS. Export the current Infomaniak zone
    and record TTLs. Verify the apex, wildcard, mail, and mta-sts addresses, including
    any AAAA records. Set the replacement PTR to `mail.r14s.ch`. Preserve MX priority
    10 for that name. Check SPF, the delegated `mail._domainkey` selector, rejecting
    DMARC, TLS reporting, DNSSEC, and the MTA-STS policy ID. Replace exposed keys
    and publish matching public records. Verify HTTPS for the apex and the policy
    at `https://mta-sts.r14s.ch/.well-known/mta-sts.txt`. Resolve expired certificates
    before admitting mail. Never connect the rehearsal VM to production.
    On a separate replacement, restore or reissue complete Certbot lineages
    including ACME state and validate renewal. Reconcile users, rotate or verify
    SSH keys, and review the provider firewall, interface names and gateway.
    Keep lab-only APT restrictions and service masks off the replacement.

11. **Switch one server at a time.** Fence the old server. Reconcile later deliveries.
    Move the address or update only affected records. Check both Infomaniak servers
    `ns41.infomaniak.com` and `ns42.infomaniak.com` and a validating resolver.
    Repeat the access and mail tests externally.
    Confirm delivery both ways with a controlled outside mailbox and
    inspect SPF, DKIM, and DMARC results. Update address checks and verify renewal.
    Restore backup access and Better Stack heartbeats separately. Enable reviewed
    jobs in stages. The review scripts check the hostname `trashbox` and the
    previous public IP. Reconcile those checks first. Expect missing report
    history and possible duplicate notices. Confirm the first real backup
    and sample restore before enabling retention. Check alerts from an
    independent channel that still works if this server goes down.

12. **Roll back on failed checks.** Block new deliveries and outbound mail.
    Preserve the replacement queue and all accepted mail. If the old host is safe,
    reconcile both copies before restoring its routing, DNS, and PTR. Allow for
    cached records. Otherwise keep the failed host isolated and rebuild from a
    safe checkpoint. Never discard a disk that holds the only copy of new mail.
