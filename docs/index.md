---
title: secrets-audit
description: Find leaked API keys and private keys without printing them. Agent skill, command and MCP server.
---

# secrets-audit

[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/eltociear/secrets-audit-mcp/blob/main/LICENSE)
[![MCP Registry](https://img.shields.io/badge/MCP_Registry-active-2da44e)](https://registry.modelcontextprotocol.io)

**Let your coding agent look for leaked API keys without the keys ending up in the chat.** 54 rules,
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
| Docker | `docker run --rm -v "$PWD:/work:ro" ghcr.io/eltociear/secrets-audit-mcp:1.2.0 --path /work` |
| MCP server | see below |

Exit codes: `0` nothing HIGH or above, `2` a HIGH or CRITICAL secret, `1` nothing could be scanned.
`--json` gives machine-readable output.

## When to use something else

This reads files on disk and matches by shape. It does **not** read git history and does not check
whether a key is live. For history, large repositories or
pre-commit hooks use [gitleaks](https://github.com/gitleaks/gitleaks); to verify keys use
[TruffleHog](https://github.com/trufflesecurity/trufflehog).

## How often is it wrong?

Measured on 78,877 files from 42 popular repositories that were not used to adjust the rules:

| | 1.1.0 | 1.2.0 |
|---|---|---|
| HIGH or CRITICAL matches | 388 | 58 |
| Files with one | 137 | 33 |
| Repositories with one | 13 of 42 | 9 of 42 |

By path and redacted text, the 58 are nearly all realistic keys written for tests or security write-ups, and none looked like a
live leak. We did not test any of them. Being in a test folder does not lower a match, because real keys
get committed there too.

What changed: placeholders (`AKIAIOSFODNN7EXAMPLE`, `YOUR_TOKEN`, `sk-xxxx`), key headers with no key after
them and local database URLs are listed as `INFO` and do not fail a scan. We have no set of real leaked keys, so
the share it **misses** is unmeasured.

## What it finds

- **Cloud**: AWS access key and secret, Google API key and service account, Heroku, DigitalOcean, Cloudflare
- **Code**: GitHub (personal, fine-grained, OAuth, app, refresh), GitLab, npm, PyPI, Docker Hub
- **Payments and shops**: Stripe (live keys CRITICAL, test keys MEDIUM), Shopify
- **Data**: database URLs with a password, Databricks, Supabase
- **Work tools**: Notion, Linear, Google OAuth client secret
- **Messaging**: Slack bot, user, app and webhook, Discord bot and webhook, Telegram, Twilio, SendGrid, Mailgun
- **AI**: OpenAI, Anthropic, OpenRouter, Groq, xAI, Perplexity, Hugging Face, Replicate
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
