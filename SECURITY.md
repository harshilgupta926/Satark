# Security policy

Security fixes go to the default branch.

## Reporting a vulnerability

Do not open a public issue. Use GitHub's **Report a vulnerability** on the Security tab. Include the affected commit, steps to reproduce and the impact. Do not include real credentials or personal data. Please allow reasonable time for a fix before disclosing.

## Before you deploy

- Run CI on the exact commit you deploy.
- Use real secrets from a secret manager. Never commit them.
- Terminate TLS in front of the API and keep PostgreSQL private.
- Set up backups off the host and run a restore drill (`scripts/postgres_backup_restore_drill.py`).
- Keep live Wazuh response disabled unless you have a private Manager API, agent allowlists and separate approver and executor identities.
- Limit request size and rate at your proxy.
- Monitor, apply dependency updates, and keep a rollback path.
