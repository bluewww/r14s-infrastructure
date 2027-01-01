# Recover r14s.ch

Use a fresh Debian 12 amd64 disk on a new VPS or on the original VPS.
Keep the old disk and its mail queue. If you have a working server, leave it
in service until you can account for mail received since the snapshot.
If you suspect a compromise, isolate it and choose an earlier backup.

For a rehearsal, use [the local drill](../lab/README.md). Never put the
lab disk into service. Its serial console logs in as root without a password.

## Select the backups

1. On a trusted workstation, open the [encrypted kit](../workstation/RECOVER.txt).
   Follow its steps to verify the Git bundle and either Restic repository.
   Keep that shell open. The commands below use its `recovery_restic` function.
   Keep the kit and repository credentials off the replacement.
2. Choose a recovery time in UTC. Check snapshot times, host, paths and tags.
   Use IDs from the repository you opened. The replica has different IDs.
   Set `FULL_ID` to the latest safe full snapshot. Set `MAIL_ID` to the latest
   compatible mail snapshot. If the full snapshot has newer mail, use its ID
   for both. Record the gap between the last backup and the outage.
3. Mount an empty encrypted volume at `/srv/r14s-recovery`. As root, extract
   the selected snapshots. Stop on any warning. Retry on an empty volume.

```sh
set -eu
umask 077
cd /srv/r14s-recovery
mountpoint -q .
chmod 700 .
mkdir full mail
recovery_restic restore "${FULL_ID:?}" --verify --target "$PWD/full"
recovery_restic restore "${MAIL_ID:?}" --verify --target "$PWD/mail" \
    --include /home --include /var/mail --include /var/lib/dovecot
```

Compare `full/var/lib/r14s-backup/inventory/{packages,manual,services}`
with the [package and account list](../vars/bootstrap.yml). Review differences.
The restore selects private files and one Maildir. It ignores the old
compiled filter, package database, SSH credentials, cron jobs and live queue.
Keep the extracts until you have checked delivery and rollback.

## Prepare the replacement

Use a private provider console with root access. This procedure requires
a clean KVM or QEMU guest. If the provider cannot detach all virtual network
adapters, prepare a separate clean disk in an offline VM before import.
Keep the original disk detached. The playbooks refuse a live host.

1. Install Debian 12 amd64 with `python3-apt`, `iproute2`, CA certificates
   and timezone data. Leave the IDs in `vars/bootstrap.yml` free.
   Omit Exim, SSH, etckeeper and the mail stack. Keep the provider's boot,
   filesystem and network configuration. Check the clock. The existing
   maintenance schedule uses `America/New_York`.
2. Place a trusted, root-owned checkout in `/opt/rebuild`. Prepare Python
   3.13 at `/opt/python/bin/python3.13` and the [pinned wheels](../requirements.txt)
   in `/opt/wheels`. Leave Debian's system Python in place. With package
   access still available, prepare the controller and cache all packages.
   Do this before attaching any private data.

```sh
set -eu
cd /opt/rebuild
/opt/python/bin/python3.13 -m venv /opt/controller
/opt/controller/bin/python -m pip install --no-index --find-links=/opt/wheels -r requirements.txt
/opt/controller/bin/python -c 'import yaml; print(*yaml.safe_load(open("vars/bootstrap.yml"))["recovery_packages"], sep="\n")' > /run/r14s-packages
apt-get update
xargs -r apt-get -y --download-only --no-install-recommends install </run/r14s-packages
```

3. Keep the matching APT indexes and archives. Shut down and take a checkpoint.
   Detach the network adapters. Attach the encrypted extracts read-only.
   Mount the volume at `/srv/r14s-recovery` as root with mode 0700.
   Expect `full/` and `mail/` below that directory. Preserve owners and symlinks.
4. In the replacement console, set the temporary hostname and marker.
   Run the restore. Stop on failure and revert to the clean checkpoint.
   Never merge a partial restore with another copy of the mailbox.

```sh
set -eu
cd /opt/rebuild
hostnamectl set-hostname r14s-rebuild
install -m 600 /dev/null /etc/r14s-rebuild
printf 'offline replacement\n' >/etc/r14s-rebuild
./recover
```

The command runs `provision.yml`, `restore.yml` and `verify.yml`.
It leaves network services masked and the mail accounts locked.
Compare the restored Maildir with the mail extract. Check the five folders,
UID lists, mail dates and ownership. Confirm the expected 15 delivery aliases
and four sender aliases. The primary account is `bluew`, UID and GID 1000.
Review the old `vmail` account and any local maildrop rules separately.

## Bring the server online

1. Keep the replacement behind a provider firewall. Detach the extracts.
   Restore the intended hostname and local hosts file. The old hostname was
   `trashbox`. Remove the temporary marker and the APT download restriction
   at `/etc/apt/apt.conf.d/99-r14s-lab-offline` on the replacement only.
   Review the [masked units](../vars/bootstrap.yml). Keep timers and cron
   stopped until you have reviewed the jobs.
2. Install the approved SSH public key for `bluew`. Set a new password for
   mail and sudo at the console. Verify SSH host fingerprints, sudo access,
   interfaces, routes and firewall zones. Keep console access through cutover.
   Start firewalld before SSH. Test a fresh key login from a trusted client.
3. Restore complete Certbot lineages and ACME state or reissue certificates
   for `r14s.ch`, `mail.r14s.ch` and `mta-sts.r14s.ch`. The restored active
   certificate files alone cannot renew. Verify service configuration,
   [renewal and reload hooks](verification.md#check-renewal-after-restoring-certbot). Compare the DKIM key with the published
   `mail._domainkey.r14s.ch` record. Rotate exposed credentials. Coordinate
   any S3 key replacement with Typ24.
4. Export the Infomaniak zone and note TTLs. Check TCP 25 in both directions,
   PTR for `mail.r14s.ch`, MX preference 10, A and AAAA records, SPF, DKIM,
   DMARC, TLS reporting, MTA-STS and DNSSEC. Check the public IP and hostname
   expected by the monitoring scripts before enabling them.
5. Unmask the required units individually. Include `postfix@.service`.
   Start rsyslog, nginx, spamd, OpenDKIM, Dovecot, Postfix and Fail2ban.
   Check `postfix@-`, `postqueue -p`, `systemctl --failed` and `ss -lntup`.
   Repeat the [access and delivery checks](verification.md) on a private
   network. Enable the verified services for startup.
6. Stop the old host accepting mail. Reconcile any later messages and its
   queue before switching. Move the address or change DNS and PTR. Verify
   both authoritative nameservers and an independent resolver. Test real
   inbound and outbound delivery with an outside mailbox. Check SPF, DKIM
   and DMARC results. Verify login, alias submission and IMAP.
7. Restore backup and heartbeat credentials separately. Verify an actual
   backup and sample restore before enabling retention. Confirm alerts
   on a channel independent of this server. Resume scheduled jobs in stages.

## Roll back

Block new deliveries and outbound mail on the replacement. Save its queue
and any accepted messages. If the old host is safe, reconcile both mailboxes
before restoring its routing, DNS and PTR. Allow for cached records.
If the old host is unsafe, keep it isolated and restore a clean checkpoint.
Never discard the only copy of a message.
