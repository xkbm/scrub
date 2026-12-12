# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.3.x | Yes |
| 1.2.x | Yes |
| 1.1.x | No (upgrade; vault v1 is read-compatible) |
| < 1.1 | No |

## Reporting a vulnerability

Use GitHub private security advisories:

<https://github.com/xkbm/scrub/security/advisories/new>

Do not open a public issue with secrets, vault files, passphrases, or reproduction data that contains real credentials.

## Threat model

- The vault is encrypted at rest with scrypt (key derivation) and AES-256-GCM (AEAD). Legacy v1 vaults are read-compatible and can be migrated with `scrub vault migrate`, which verifies the result and keeps a `.v1.bak` backup.
- The broker is an application-layer control: it holds secrets in memory, injects them only into approved profiles, and redacts output. It does not expose a `get_secret` operation.
- The vault lives outside the project workspace by default and is written atomically.

## Non-goals

- **OS isolation.** Scrub does not create a second OS user, service account, container, or hard ACL boundary. Broker and agent normally run as the same user, so a compromised agent with shell access is outside the broker's guarantees. Run the agent in a separate OS account or container if you need a hard boundary.
- **Protection from the same account.** Same-user processes may read files the user can read, connect to the broker pipe, or inspect the broker process.
- **Memory zeroization.** Python strings and process memory are not locked or reliably wiped.
- **Passphrase recovery.** There is no recovery mechanism; losing the passphrase means losing the vault.
- **Multi-user or hosted operation.** Scrub is a local, single-user tool.
- **Detection as a guarantee.** Sanitizing is pattern-based: a value that does not look like a secret (for example a short fake key) can pass through untouched. The guard blocks direct reads of protected files, but it is not a sandbox: an agent with shell access can still try other paths. Keep real secrets out of the workspace and in the vault.

## Operational guidance

- Keep the vault outside repositories and backups that sync to third parties.
- Do not export `SCRUB_VAULT_PASSPHRASE` into an environment the agent can read; the default configuration ignores it unless explicitly enabled.
- Treat a compromised agent account as equivalent to a compromised vault passphrase.
