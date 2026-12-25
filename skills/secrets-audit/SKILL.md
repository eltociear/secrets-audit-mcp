---
name: secrets-audit
description: Finds leaked API keys, tokens and private keys in files, without printing them. Use before committing, publishing or sharing code, when the user asks whether a repository or folder contains secrets or credentials, or after a key may have leaked. Covers AWS, Google, GitHub, Stripe, Slack, OpenAI, Anthropic, npm, private keys and more. Checks files on disk, not git history.
license: MIT
compatibility: Python 3.6+, standard library only. No network.
allowed-tools: Glob Bash(python3 "${CLAUDE_SKILL_DIR}/scripts/secrets_audit.py" *)
---

# Secrets Audit

## Rules

- **Never print, copy or repeat a secret value**, not even part of one beyond what the scanner shows.
  Do not open a flagged file to look at the value: refer to it by file, line and type.
- Do not test whether a key works.

## 1. Scan

The scanner is `scripts/secrets_audit.py`, next to this file.

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/secrets_audit.py" --path .
```

Exit codes: `0` nothing HIGH or above, `2` HIGH or CRITICAL found, `1` nothing could be scanned.
**`1` is not a pass.** Run the command on its own: a nonzero exit code is shown to you, and an added
`; echo $?` only triggers a permission prompt.

## 2. Judge

`INFO` means a placeholder or a documentation example (`AKIAIOSFODNN7EXAMPLE`); mention those in one
line at most. Everything else is judged by shape, so made-up keys in tests also match. Use the path,
line and redacted text to tell them apart, but do not dismiss a match only because it is in a test
folder. If you cannot tell, ask the user.

## 3. Report

List each real or possible secret: file, line, type. Then, in this order:

1. **Revoke or rotate it at the provider.** If it was ever committed or shared, deleting it is not enough.
2. Move it to an environment variable or a secret manager, and add the file to `.gitignore`.
3. Check git history, which this scanner does not read: `gitleaks git .` does.

If nothing was found, say how many files were scanned and that history was not checked. If the scan
did not run, the result is **not checked**.
