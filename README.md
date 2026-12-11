# scrub

[![CI](https://github.com/xkbm/scrub/actions/workflows/ci.yml/badge.svg)](https://github.com/xkbm/scrub/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#why-scrub)
[![MCP Ready](https://img.shields.io/badge/MCP-stdio%20server-purple.svg)](#mcp-setup)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Stop pasting production secrets into LLMs.**
`scrub` is a zero-dependency, offline **reversible secret & PII sanitizer** for logs, `.env` files, JSON payloads, and stacktraces—with a **built-in MCP stdio server** for Claude Desktop, Cursor, OpenCode, and VS Code.

Instead of destroying context with `***`, `scrub` replaces sensitive values with **deterministic, consistent placeholders** (`<IP_1>`, `<EMAIL_1>`, `<DB_URL_1>`, `<SECRET_1>`) so an AI can still trace relationships across files—and lets you **restore** your real values locally with one command or write them directly to disk without ever exposing them to the model.

## See It in Action

**1. Raw log on your machine:**
```text
2026-12-11T00:25:00Z ERROR auth failed for alice@acme.com from 192.168.10.42
DB=postgres://admin:S3cr3tPass!@10.0.0.15:5432/prod
API_KEY=my_prod_secret_9f8a7b6c5d
PATH=/Users/kbm/proyectos/api/server.py
```

**2. What `scrub --map .scrub-map.json` sends to the AI:**
```text
2026-12-11T00:25:00Z ERROR auth failed for <EMAIL_1> from <IP_1>
DB=<DB_URL_1>
API_KEY=<SECRET_1>
PATH=<HOME_1>/proyectos/api/server.py
```

**3. AI replies with placeholders -> `scrub restore --map .scrub-map.json` restores your exact values locally.**

## Why `scrub`?

| Feature | `scrub` | `***` Masking | Manual Redaction |
|---|---|---|---|
| **Reversible round-trip (`restore`)** | Yes | No | No |
| **Consistent IDs across files** | `<IP_1>` stays `<IP_1>` | Everything looks identical | Error-prone |
| **Blind MCP write (`restore_to_file`)** | Built-in (`stdio`) | No | No |
| **Zero dependencies / 100% offline** | Pure Python stdlib | Varies | Manual |
| **Allowlist (`--allow` / `.scrubignore`)** | Exact + glob wildcards | Rarely | Manual |

## Install

Run directly with `uvx` or install globally with `pipx` / `pip`:

```bash
# Run instantly without installing
uvx --from git+https://github.com/xkbm/scrub.git scrub --help

# Install CLI globally
pipx install git+https://github.com/xkbm/scrub.git

# Or with pip
pip install git+https://github.com/xkbm/scrub.git
```

## Quick Start

```bash
# Pipe logs directly
cat error.log | scrub

# Sanitize with a local reversible map (saved with chmod 600)
scrub .env app.log --map .scrub-map.json > safe_for_ai.txt

# Restore placeholders in an AI-generated patch
scrub restore --map .scrub-map.json ai_patch.txt

# Keep specific safe values or glob patterns unredacted (or put them in .scrubignore)
scrub app.log --allow "10.0.*" --allow "*@example.com"

# CI / pre-commit secret check across files or whole directories (skips .git, venvs, binaries)
scrub --check .

# JSON or Markdown output for agents & reports
cat error.log | scrub -f json
cat error.log | scrub -f md
```

## Automatic Agent Setup (Install & Uninstall)

Configure MCP + automatic secret guards in one command without overwriting your existing config:

```bash
# Auto-detect agents in the project (defaults to OpenCode)
scrub init

# Or target specific agents
scrub init --opencode --claude --cursor --codex
scrub init --all

# Cleanly remove scrub from any or all agents
scrub uninstall --all
scrub uninstall --opencode
```

What `scrub init` configures:
- **OpenCode (`opencode.json` + `.opencode/plugins/scrub-guard/index.ts`)**: registers `mcp.servers.scrub` (`codemode: false`), adds `permissions` rules blocking direct reads of `.env*`/`.scrub-map.json*`/`*.pem`/`*.key`, and installs a V2 `@opencode/plugin` guard that blocks sensitive reads in `execute.before` and scrubs `bash`/`read`/`grep` outputs in `execute.after`.
- **Claude Code (`.mcp.json` + `.claude/settings.json`)**: registers MCP + `PreToolUse` / `UserPromptSubmit` hooks via `scrub hook claude`.
- **Cursor (`.cursor/mcp.json` + `.cursor/hooks.json`)**: registers MCP + `beforeReadFile`, `beforeTabFileRead`, `preToolUse`, `beforeShellExecution`, and `beforeSubmitPrompt` with `failClosed: true`.
- **Codex CLI (`.codex/hooks.json`)**: registers `PreToolUse` and `UserPromptSubmit` hooks (run `/hooks` inside Codex once to trust).

## MCP Setup

Add `scrub` as a local `stdio` MCP server in **Claude Desktop**, **Cursor**, **OpenCode**, or **VS Code**:

```json
{
  "mcpServers": {
    "scrub": {
      "command": "scrub",
      "args": ["mcp"]
    }
  }
}
```

If running without global install, use `"command": "python3", "args": ["-m", "scrub", "mcp"]`.

### Exposed MCP Tools
- `scrub_file` — read and sanitize a local file without modifying it (`path`, `strict`, `entropy`, `allow`, `map_path`)
- `restore_to_file` — restore placeholders using `map_path` and write directly to `target_path` on disk **without returning any secret values to the model context**
- `scrub_text` — sanitize raw text/logs (`text`, `strict`, `entropy`, `allow`, `map_path`)
- `restore_text` — restore placeholders and return restored text (for local pipelines)

### Zero-Leak Agent Workflow
To keep real credentials completely out of the LLM's context window from start to finish:
1. Have the agent read sensitive files via `scrub_file(path=".env", map_path=".scrub-map.json")` — it only sees placeholders like `<API_KEY_1>` and `<DB_URL_1>`.
2. Have the agent write its updated config/code via `restore_to_file(text=..., target_path=".env", map_path=".scrub-map.json")` — `scrub` restores the real values directly on disk and returns only `{ "status": "written", "placeholders_restored": 2 }` to the model.

## Performance

Measured on **30,000 log lines (4.01 MB)** with 60,000 redactions via `benchmarks/bench_scrub.py`:
- **1,445.24 ms** total elapsed time (**2.78 MB/s**) using $O(N \log N)$ interval resolution (`bisect`).

## Development

```bash
git clone https://github.com/xkbm/scrub.git
cd scrub
python3 -m unittest discover -s tests -v
python3 benchmarks/bench_scrub.py
```

## License

MIT
