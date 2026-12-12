<div align="center">

# scrub

**Give your AI full debugging context without ever exposing real secrets.**

[![CI](https://github.com/xkbm/scrub/actions/workflows/ci.yml/badge.svg)](https://github.com/xkbm/scrub/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/scrub-agent.svg)](https://pypi.org/project/scrub-agent/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![AES-256-GCM](https://img.shields.io/badge/vault-AES--256--GCM-brightgreen.svg)](#secure-mode-encrypted-vault--broker)
[![MCP Ready](https://img.shields.io/badge/MCP-stdio%20server-purple.svg)](#mcp-server-scrub-mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

[Install](#install) · [Quick Start](#quick-start-interactive) · [OpenCode Setup](#opencode-setup-scrub-init--scrub-uninstall) · [Vault & Broker](#secure-mode-encrypted-vault--broker) · [MCP Tools](#mcp-server-scrub-mcp) · [Security Model](#security-model)

</div>

> [!CAUTION]
> **Under active development:** This project is still in development and is not yet recommended for production use. Feel free to try it out, share feedback or suggestions, and open an [issue](https://github.com/xkbm/scrub/issues) or pull request!

`scrub` is an offline **secret & PII sanitizer** with an **AES-256-GCM encrypted local vault**, a **local execution broker**, a **built-in MCP stdio server**, and one-command **OpenCode** integration.

Instead of destroying context with `***`, `scrub` replaces sensitive values with **deterministic, consistent placeholders** so an AI can still trace relationships across files and logs—without seeing the underlying credentials:

<div align="center">
  <img src="assets/terminal-demo.svg" alt="OpenCode + scrub-guard animated terminal demo" width="820" />
</div>

## Two Modes

<div align="center">
  <img src="assets/architecture-flow.svg" alt="scrub-guard and broker animated architecture flow" width="820" />
</div>

| Feature | Standard (`scrub init`) | Secure Broker (`scrub init --secure`) |
|---|---|---|
| **Best for** | Local log & config scrubbing | Production-style secret isolation |
| **Secret storage** | Local `.scrub-map.json` (`chmod 600`) | Passphrase-encrypted **AES-256-GCM** vault outside workspace |
| **Execution** | Direct CLI / MCP sanitization | Local IPC broker injects secrets into approved profiles |
| **Encoded leak scrubbing** | Pattern & entropy detection | Scrubs raw + URL, Base64, hex & JSON-escaped variants |
| **Disk restore (`restore_to_file`)** | Disabled by default (opt-in) | Always disabled & hidden |

## Install

```bash
# Run without installing
uvx --from scrub-agent scrub --help

# Install globally with pipx (recommended)
pipx install scrub-agent

# Or install with pip
pip install scrub-agent
```

<details>
<summary>Install directly from GitHub (latest main)</summary>

```bash
pipx install git+https://github.com/xkbm/scrub.git
# Or inside a virtualenv / project
pip install git+https://github.com/xkbm/scrub.git
```

</details>

> [!NOTE]
> `scrub-agent` uses a PyPI [Trusted Publisher](https://docs.pypi.org/trusted-publishers/). Releases tagged `v*` are published automatically by `.github/workflows/publish.yml` with no PyPI password stored in GitHub.

## Quick Start (interactive)

```bash
scrub setup
```

Guided setup: installs the OpenCode guard, and if it finds a `.env`, offers to move those secrets into the encrypted vault, writes `.env.example`, and can save a `dev` profile—no manual JSON editing required.

## Quick Start (CLI)

```bash
# Pipe logs directly
cat error.log | scrub

# Sanitize with a local reversible map (saved with chmod 600)
scrub .env app.log --map .scrub-map.json > safe_for_ai.txt

# Restore placeholders locally
scrub restore --map .scrub-map.json ai_patch.txt

# Keep specific safe values or glob patterns unredacted (or put them in .scrubignore)
scrub app.log --allow "10.0.*" --allow "*@example.com"

# CI / pre-commit secret check across files or directories (skips .git, venvs, binaries)
scrub --check .

# JSON or Markdown output
cat error.log | scrub -f json
cat error.log | scrub -f md
```

## OpenCode Setup (`scrub init` / `scrub uninstall`)

Configure the MCP server, native permissions, and automatic `scrub-guard` plugin in one command without overwriting your existing `opencode.json`:

```bash
# Install globally for OpenCode (recommended: works across all projects)
scrub init
scrub init --secure   # Secure broker mode (no plaintext map)

# Or install only for a specific project
scrub init --project
scrub init --secure --path /path/to/project

# Cleanly remove the integration (global by default, or --project / --path)
scrub uninstall
scrub uninstall --project
```

What `scrub init` configures:
- **`opencode.json`**: registers `mcp.servers.scrub` (`codemode: false`) and adds native OpenCode `permissions` rules that deny `read`/`edit` of `.env*` (except `.env.example`/`.sample`/`.template`), `.scrub-map.json*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `.npmrc`, `.pypirc`, `.netrc`, `.scrubconfig.json`, `vault.json`, `vault.bin`, and the guard plugin's own files. OpenCode enforces these even if the plugin is not loaded.
- **`.opencode/plugins/scrub-guard/index.ts`**: installs a V2 `@opencode/plugin` guard that blocks sensitive file reads and shell commands in `execute.before` and scrubs tool outputs in `execute.after` (failing closed by default if the sanitizer cannot run).
- **`.scrubconfig.json`**: stores project detection/security policies (`--secure` enables `sanitizer: "broker"`, `mode: "strict"`, `allow_map: false`, `allow_restore_to_file: false`).

## Secure Mode: Encrypted Vault & Broker

Keep real secrets completely outside the repository and out of the AI's reach:

```bash
# 1. Initialize encrypted vault outside the workspace (scrypt + AES-256-GCM)
scrub vault init

# 2. Import secrets from .env (and optionally generate a placeholder .env.example)
scrub vault import .env --to-example .env.example

# Or add/manage secrets individually (never prints secret values)
scrub vault set STRIPE_KEY
scrub vault list
scrub vault rotate

# Legacy v1 vaults keep working; migrate them once (verified backup, rollback on failure)
scrub vault migrate

# 3. Define approved command profiles in your global config (`scrub config path`)
scrub config init --global

# 4. Start the local broker in a separate terminal
scrub broker start
```

<details>
<summary>Example global <code>config.json</code> profile (run <code>scrub config path</code> to see its location)</summary>

```json
{
  "broker": {
    "profiles": {
      "test": {
        "description": "Run integration tests with injected API_KEY",
        "command": ["pytest", "-q"],
        "secrets": ["API_KEY"],
        "allow_extra_args": true,
        "args_pattern": "^[A-Za-z0-9_./=-]+$"
      }
    }
  }
}
```

</details>

Then run profiles from CLI (`scrub run test`) or let OpenCode invoke `scrub_profiles` and `scrub_run` via MCP. `scrub sanitize` pipes stdin through the running broker and exits non-zero if the broker is unavailable.

## MCP Server (`scrub mcp`)

| Tool | Purpose | Default in `--secure` |
|---|---|---|
| `scrub_text` | Sanitize raw text/logs (routes via broker when running; fails closed if stopped) | Enabled |
| `scrub_file` | Read and sanitize a workspace file without modifying it | Enabled |
| `scrub_profiles` | List approved broker profile names and descriptions (never secret values) | Enabled |
| `scrub_run` | Execute an approved broker profile with secret injection and scrubbed `stdout`/`stderr` | Enabled |
| `restore_to_file` | Write restored plaintext to disk (`security.allow_restore_to_file` to opt in) | Hidden & disabled |
| `restore_text` | Return plaintext secrets to caller (`SCRUB_MCP_ALLOW_RESTORE_TEXT=1` to opt in) | Disabled |

> [!IMPORTANT]
> MCP calls that use a reversible map must use the reserved name `.scrub-map.json` (any other name is rejected) so the agent guard can block reads of the map itself.

## Configuration (`scrub config`)

```bash
scrub config init            # Create project .scrubconfig.json
scrub config init --global   # Create user-global config.json
scrub config show            # Print effective merged config
scrub config path            # Print config and vault paths
```

Set `"placeholder_mode": "opaque"` under `detection` if you prefer randomized `<CATEGORY_REDACTED_token>` placeholders without sequential indices.

## Security Model

- **What `scrub` guarantees:** In `--secure` mode with the broker running, secrets are encrypted at rest outside the workspace with AES-256-GCM (`scrypt` KDF), never stored in `.scrub-map.json`, never returned by `scrub_profiles` / `scrub_run` / `restore_text`, and scrubbed (including encoded variants) from tool and profile outputs. Legacy v1 vaults are read-only until `scrub vault migrate` re-encrypts them with a verified backup.
- **What `scrub` does not replace:** Path/command hooks and MCP policies are an application-layer defense, not an OS sandbox. If an agent has unrestricted shell, file-write, or network-egress permissions on the same OS account, it can still run custom scripts or exfiltrate reachable files. Scrub deliberately does not add a second OS user, service, or container. For a hard isolation boundary, run the agent in a separate OS user/container without access to the vault or passphrase. See [SECURITY.md](SECURITY.md).

## Performance

Measured on **30,000 log lines (4.01 MB)** with 60,000 redactions via `benchmarks/bench_scrub.py`:
- **~1.4 s** total elapsed time using $O(N \log N)$ interval resolution (`bisect`).

## Development & Contributing

```bash
git clone https://github.com/xkbm/scrub.git
cd scrub
python3 -m unittest discover -s tests -v
python3 benchmarks/bench_scrub.py
```

Contributions, bug reports, and ideas are welcome—open an [issue](https://github.com/xkbm/scrub/issues) or submit a pull request.

## License

MIT
