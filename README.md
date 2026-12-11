# scrub

**AI-ready, reversible secret & PII sanitizer** for logs, `.env` files, JSON payloads, stacktraces, and code—with a **built-in zero-dependency MCP server**.

Before pasting production logs or configs into **OpenCode, Claude, ChatGPT, or Cursor**, run them through `scrub`. It replaces secrets, tokens, DB URLs, emails, IPs, and user home paths with **deterministic, consistent placeholders** (`<TOKEN_1>`, `<IP_1>`, `<DB_URL_1>`) so the AI can still debug relationships—and lets you **restore** your real values locally when the AI gives you a fix.

## Why `scrub`?

- **Consistent & structure-preserving:** The same IP or token gets the same placeholder across a file or session, and key names (`DATABASE_PASSWORD=<SECRET_1>`) stay intact.
- **Reversible AI round-trip (`--map` + `restore`):** Sanitize locally -> ask AI -> restore real values into the AI's patch with `scrub restore`.
- **100% AI-native (`scrub mcp`):** Zero-dependency Model Context Protocol (MCP) stdio server exposing `scrub_text`, `scrub_file`, and `restore_text` to OpenCode, Claude Desktop, and Cursor.
- **Zero dependencies, 100% offline:** Pure Python 3.10+ standard library. Your secrets never leave your machine.

## Quick Start

```bash
# Pipe logs directly
cat error.log | scrub

# Sanitize with a local reversible map
scrub .env app.log --map .scrub-map.json > safe_for_ai.txt

# Restore placeholders in an AI-generated fix
scrub restore --map .scrub-map.json ai_patch.txt

# CI / pre-commit secret check (exits 1 if secrets/PII found)
scrub --check config.yaml

# JSON or Markdown output for agents
cat error.log | scrub -f json
cat error.log | scrub -f md
```

## MCP Setup (OpenCode / Claude Desktop / Cursor)

Add `scrub` as a local stdio MCP server:

```json
{
  "mcpServers": {
    "scrub": {
      "command": "python3",
      "args": ["-m", "scrub", "mcp"]
    }
  }
}
```

## Development

```bash
python3 -m unittest discover -s tests -v
python3 benchmarks/bench_scrub.py
```

## License

MIT
