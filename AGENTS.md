# Development

Work offline with synthetic fixtures. Keep real credentials, mailbox contents
and backups out of tests.

Run `./infra doctor` for setup problems. Run `./infra lint` while editing and
`./infra check` before finishing. Add `--verbose` to see successful check output.

After editing `files/`, run `./infra prepare` and review the generated changes
with `git diff`. `./infra diff` compares committed files only.

Use `./infra test` only for an authorized workstation rehearsal with real backups.
Production commands require explicit authorization.

See [verification](docs/verification.md), [deployment and rollback](docs/changes.md)
and [disaster recovery](docs/recovery.md).
