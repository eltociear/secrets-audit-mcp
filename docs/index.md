---
title: secrets-audit
description: Find leaked API keys and private keys without printing them. Agent skill, command and MCP server.
---

# secrets-audit

[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/eltociear/secrets-audit-mcp/blob/main/LICENSE)
[![MCP Registry](https://img.shields.io/badge/MCP_Registry-active-2da44e)](https://registry.modelcontextprotocol.io)

**Let your coding agent look for leaked API keys without the keys ending up in the chat.** 39 rules,
one Python file, no dependencies, no network. Works as an agent skill, a command and an MCP server.

```
/plugin install secrets-audit --marketplace eltociear/secrets-audit-mcp
```

Then ask: *"Are there any secrets in this repo before I push it?"*

> **Update if you use 1.0.x.** It redacted the match but printed the surrounding text, which
> contained the secret in clear. 1.1.0 shows only the redacted form.

## Install

| Where | How |
|---|---|
| Claude Code | `/plugin install secrets-audit --marketplace eltociear/secrets-audit-mcp` |
| Codex, Cursor and other agents | `npx skills add eltociear/secrets-audit-mcp` |
| Terminal or CI | `git clone https://github.com/eltociear/secrets-audit-mcp`, then `python3 secrets-audit-mcp/server.py --path .` |
| Docker | `docker run --rm -v "$PWD:/work:ro" ghcr.io/eltociear/secrets-audit-mcp:1.1.0 --path /work` |
| MCP server | see below |

Exit codes: `0` nothing HIGH or above, `2` a HIGH or CRITICAL secret, `1` nothing could be scanned.
`--json` gives machine-readable output.

## When to use something else

This reads files on disk and matches by shape. It does **not** read git history and does not check
whether a key is live, so examples and test fixtures also match. For history, large repositories or
pre-commit hooks use [gitleaks](https://github.com/gitleaks/gitleaks); to verify keys use
[TruffleHog](https://github.com/trufflesecurity/trufflehog). We have not measured this scanner's
false-alarm rate.

## What it finds

- **Cloud**: AWS access key and secret, Google API key and service account, Heroku, DigitalOcean, Cloudflare
- **Code**: GitHub (personal, fine-grained, OAuth, app, refresh), npm, Docker Hub
- **Payments**: Stripe secret and restricted keys
- **Messaging**: Slack bot, user and webhook, Discord bot and webhook, Telegram, Twilio, SendGrid, Mailgun
- **AI**: OpenAI, Anthropic, Hugging Face, Replicate
- **Web3**: Ethereum private key, Alchemy, Infura
- **Keys**: RSA, EC, OpenSSH, PGP and other PEM private keys
- **Generic**: JWT, `secret = "..."` assignments

`.git`, `node_modules`, `dist`, `build` and virtual environments are skipped. Files are read up to 2 MB.

## MCP server

```json
{
  "mcpServers": {
    "secrets-audit": {
      "type": "stdio",
      "command": "python3",
      "args": ["/path/to/secrets-audit-mcp/server.py"]
    }
  }
}
```

Tools: `scan` (text), `scan_file`, `scan_directory`.

## Related

- [skill-audit](https://github.com/eltociear/skill-audit-mcp): is this agent skill or MCP server malicious?
- [supply-chain-audit](https://github.com/eltociear/supply-chain-audit): is this package, extension or action malicious?

## License

MIT. See [LICENSE](https://github.com/eltociear/secrets-audit-mcp/blob/main/LICENSE).
