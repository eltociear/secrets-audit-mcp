#!/usr/bin/env python3
"""
secrets-audit: MCP server and command line
Detects leaked credentials and secrets in source code / configs.

Zero dependencies. Single file. Python 3.6+.
MCP protocol (JSON-RPC 2.0 over stdio).

Command line:
  python3 server.py --path .            # exit 2 if a HIGH or CRITICAL secret is found
  python3 server.py --path . --json

MCP server, in .mcp.json:
  {
    "secrets-audit": {
      "type": "stdio",
      "command": "python3",
      "args": ["server.py"]
    }
  }
"""

import sys
import json
import math
import re
import os
import base64

VERSION = "1.2.0"
PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "secrets-audit"

# ────────────────────────────────────────────────────────
# Secret signatures
# Each rule: id, name, severity, regex (anchored), entropy_min (optional)
# Severity: CRITICAL (active key formats), HIGH (private keys), MEDIUM (probable), LOW (heuristic)
# ────────────────────────────────────────────────────────

RULES = [
    # AWS
    {"id": "aws_access_key_id", "name": "AWS Access Key ID", "severity": "CRITICAL",
     "regex": r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"},
    {"id": "aws_secret_key", "name": "AWS Secret Access Key", "severity": "CRITICAL", "mixed": True,
     "regex": r"(?i)aws(.{0,20})?(secret|sk)(.{0,20})?[\"'`=:\s][\"'`]?([A-Za-z0-9/+=]{40})[\"'`]?"},

    # Google / GCP
    {"id": "gcp_api_key", "name": "Google API Key", "severity": "CRITICAL",
     "regex": r"\bAIza[0-9A-Za-z\-_]{35}\b"},
    {"id": "gcp_service_account", "name": "GCP Service Account JSON", "severity": "CRITICAL",
     "regex": r"\"type\":\s*\"service_account\"", "file_needs": r"\"private_key\"\s*:\s*\"-----BEGIN"},

    # GitHub
    {"id": "github_pat", "name": "GitHub Personal Access Token", "severity": "CRITICAL",
     "regex": r"\bghp_[0-9A-Za-z]{36}\b"},
    {"id": "github_oauth", "name": "GitHub OAuth Token", "severity": "CRITICAL",
     "regex": r"\bgho_[0-9A-Za-z]{36}\b"},
    {"id": "github_app", "name": "GitHub App Token", "severity": "CRITICAL",
     "regex": r"\b(ghu|ghs)_[0-9A-Za-z]{36}\b"},
    {"id": "github_refresh", "name": "GitHub Refresh Token", "severity": "CRITICAL",
     "regex": r"\bghr_[0-9A-Za-z]{36}\b"},
    {"id": "github_fine_pat", "name": "GitHub Fine-grained PAT", "severity": "CRITICAL",
     "regex": r"\bgithub_pat_[0-9A-Za-z_]{82}\b"},

    # Stripe
    {"id": "stripe_secret_key", "name": "Stripe Secret Key", "severity": "CRITICAL",
     "regex": r"\bsk_live_[0-9A-Za-z]{24,99}\b"},
    {"id": "stripe_restricted_key", "name": "Stripe Restricted Key", "severity": "CRITICAL",
     "regex": r"\brk_live_[0-9A-Za-z]{24,99}\b"},
    {"id": "stripe_test_key", "name": "Stripe Test-mode Key", "severity": "MEDIUM",
     "regex": r"\b[sr]k_test_[0-9A-Za-z]{24,99}\b"},

    # Slack
    {"id": "slack_bot_token", "name": "Slack Bot Token", "severity": "CRITICAL",
     "regex": r"\bxoxb-[0-9]{10,}-[0-9]{10,}-[0-9A-Za-z]{24,}\b"},
    {"id": "slack_user_token", "name": "Slack User Token", "severity": "CRITICAL",
     "regex": r"\bxoxp-[0-9]{10,}-[0-9]{10,}-[0-9]{10,}-[0-9A-Za-z]{32}\b"},
    {"id": "slack_webhook", "name": "Slack Webhook URL", "severity": "HIGH",
     "regex": r"https://hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9A-Za-z]{24,}"},

    # OpenAI / Anthropic / AI providers
    {"id": "openai_key", "name": "OpenAI API Key", "severity": "CRITICAL", "mixed": True,
     "regex": r"\bsk-(?!ant-|or-v1-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}\b"},
    {"id": "anthropic_key", "name": "Anthropic API Key", "severity": "CRITICAL",
     "regex": r"\bsk-ant-(?:api|admin|oat|ort)[0-9]{2}-[A-Za-z0-9_\-]{80,}\b"},
    {"id": "huggingface_token", "name": "HuggingFace Token", "severity": "CRITICAL", "mixed": True,
     "regex": r"\bhf_[A-Za-z0-9]{30,}\b"},
    {"id": "replicate_token", "name": "Replicate API Token", "severity": "CRITICAL",
     "regex": r"\br8_[A-Za-z0-9]{37}\b"},
    {"id": "openrouter_key", "name": "OpenRouter API Key", "severity": "CRITICAL",
     "regex": r"\bsk-or-v1-[a-f0-9]{64}\b"},
    {"id": "groq_key", "name": "Groq API Key", "severity": "CRITICAL",
     "regex": r"\bgsk_[A-Za-z0-9]{52}\b"},
    {"id": "xai_key", "name": "xAI API Key", "severity": "CRITICAL",
     "regex": r"\bxai-[A-Za-z0-9]{80}\b"},
    {"id": "perplexity_key", "name": "Perplexity API Key", "severity": "CRITICAL",
     "regex": r"\bpplx-[A-Za-z0-9]{48}\b"},

    # Cloud / infra
    {"id": "heroku_api_key", "name": "Heroku API Key", "severity": "CRITICAL",
     "regex": r"(?i)heroku(.{0,20})?[\"'`=:\s][\"'`]?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})[\"'`]?"},
    {"id": "digitalocean_token", "name": "DigitalOcean Token", "severity": "CRITICAL",
     "regex": r"\bdop_v1_[a-f0-9]{64}\b"},
    {"id": "cloudflare_api_token", "name": "Cloudflare API Token", "severity": "CRITICAL", "mixed": True,
     "regex": r"(?i)(?:\bcf|cloudflare)(.{0,5})?(api|token)(.{0,20})?[\"'`=:\s][\"'`]?([A-Za-z0-9_-]{40})[\"'`]?"},

    # Database / messaging
    {"id": "twilio_sid", "name": "Twilio Account SID (an identifier, not a secret)", "severity": "LOW",
     "regex": r"\bAC[0-9a-f]{32}\b"},
    {"id": "sendgrid_key", "name": "SendGrid API Key", "severity": "CRITICAL",
     "regex": r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"},
    {"id": "mailgun_key", "name": "Mailgun API Key", "severity": "CRITICAL",
     "regex": r"\bkey-[a-f0-9]{32}\b"},

    # Private keys
    {"id": "rsa_private_key", "name": "RSA Private Key", "severity": "HIGH",
     "regex": r"-----BEGIN RSA PRIVATE KEY-----", "pem": True},
    {"id": "ec_private_key", "name": "EC Private Key", "severity": "HIGH",
     "regex": r"-----BEGIN EC PRIVATE KEY-----", "pem": True},
    {"id": "openssh_private", "name": "OpenSSH Private Key", "severity": "HIGH",
     "regex": r"-----BEGIN OPENSSH PRIVATE KEY-----", "pem": True},
    {"id": "pgp_private", "name": "PGP Private Key Block", "severity": "HIGH",
     "regex": r"-----BEGIN PGP PRIVATE KEY BLOCK-----", "pem": True},
    {"id": "generic_private_key", "name": "Generic Private Key", "severity": "HIGH",
     "regex": r"-----BEGIN (?!RSA |EC |OPENSSH )[A-Z ]*PRIVATE KEY-----", "pem": True},

    # Crypto / Web3
    {"id": "ethereum_private_key", "name": "Ethereum Private Key", "severity": "CRITICAL",
     "regex": r"\b0x[a-fA-F0-9]{64}\b", "context_terms": ["private", "secret", "mnemonic"]},
    {"id": "alchemy_api_key", "name": "Alchemy API Key", "severity": "HIGH", "mixed": True,
     "regex": r"(?i)alchemy(.{0,20})?[\"'`=:\s][\"'`]?([A-Za-z0-9_-]{32})[\"'`]?"},
    {"id": "infura_project_id", "name": "Infura Project ID", "severity": "MEDIUM",
     "regex": r"https://[a-z0-9-]+\.infura\.io/v3/[a-f0-9]{32}"},

    # JWT
    {"id": "jwt_token", "name": "JWT (JSON Web Token)", "severity": "MEDIUM",
     "regex": r"\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b"},

    # Generic high-entropy
    {"id": "generic_secret_assign", "name": "Generic 'secret' Assignment", "severity": "LOW", "random": True,
     "regex": r"(?i)(api[_-]?key|secret|passwd|password|token)\s*[=:]\s*[\"'`]([A-Za-z0-9_\-]{20,})[\"'`]"},

    # NPM
    {"id": "npm_token", "name": "npm Access Token", "severity": "CRITICAL",
     "regex": r"\bnpm_[A-Za-z0-9]{36}\b"},
    {"id": "pypi_token", "name": "PyPI Upload Token", "severity": "CRITICAL",
     "regex": r"\bpypi-AgE[A-Za-z0-9_\-]{60,}"},

    # Code hosting and work tools
    {"id": "gitlab_pat", "name": "GitLab Personal Access Token", "severity": "CRITICAL",
     "regex": r"\bglpat-[A-Za-z0-9_\-]{20,}(?:\.[0-9a-z.]+)?"},
    {"id": "google_oauth_secret", "name": "Google OAuth Client Secret", "severity": "HIGH",
     "regex": r"\bGOCSPX-[A-Za-z0-9_\-]{28}\b"},
    {"id": "slack_app_token", "name": "Slack App-level Token", "severity": "CRITICAL",
     "regex": r"\bxapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-f0-9]{64}\b"},
    {"id": "notion_token", "name": "Notion Integration Token", "severity": "CRITICAL",
     "regex": r"\bntn_[A-Za-z0-9]{40,}\b"},
    {"id": "linear_key", "name": "Linear API Key", "severity": "CRITICAL",
     "regex": r"\blin_api_[A-Za-z0-9]{40}\b"},
    {"id": "shopify_token", "name": "Shopify Access Token", "severity": "CRITICAL",
     "regex": r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b"},

    # Data platforms
    {"id": "databricks_token", "name": "Databricks Token", "severity": "CRITICAL",
     "regex": r"\bdapi[a-f0-9]{32}\b"},
    {"id": "supabase_secret_key", "name": "Supabase Secret Key", "severity": "CRITICAL",
     "regex": r"\bsb_secret_[A-Za-z0-9_\-]{20,}"},
    {"id": "database_url", "name": "Database URL With Password", "severity": "HIGH", "db_url": True,
     "regex": r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)(?:\+\w+)?://[^\s:/@'\"`<>]*:([^\s@/'\"`<>]{6,})@([\w.\-]+)"},

    # Docker
    {"id": "docker_hub_pat", "name": "Docker Hub PAT", "severity": "HIGH",
     "regex": r"\bdckr_pat_[A-Za-z0-9_\-]{27,}\b"},

    # Telegram
    {"id": "telegram_bot_token", "name": "Telegram Bot Token", "severity": "CRITICAL",
     "regex": r"\b[0-9]{8,12}:AA[A-Za-z0-9_\-]{33}\b"},

    # Discord
    {"id": "discord_bot_token", "name": "Discord Bot Token", "severity": "CRITICAL", "mixed": True,
     "regex": r"\b[MN][A-Za-z0-9_-]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}\b"},
    {"id": "discord_webhook", "name": "Discord Webhook", "severity": "HIGH",
     "regex": r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,}"},
]

# Severity weight for risk scoring
SEV_WEIGHT = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 8, "LOW": 3, "INFO": 0}

# Documentation and tests are full of strings with the shape of a key. These are shown as INFO and never
# fail a scan. Being in a test folder is not enough: real keys get committed there too.
PLACEHOLDER = re.compile(
    r"example|placeholder|your[_-]?|change[_-]?me|dummy|sample|redacted|replace|insert|"
    r"x{4,}|\*{3,}|\.{3}|123456|abcdef|(.)\1{5,}|(.{2,10}?)\2{2,}", re.I)
_DB_DUMMY = re.compile(r"^(?:pass(?:word|wd)?\d*|secret|postgres|mysql|root|admin|user|test\w*|guest|\W*\$.*|\{.*|%.*|\[.*)$", re.I)
_PEM_BODY = re.compile(r"(?:\s|\\[nr]|[\"'+,]|(?:Proc-Type|DEK-Info|Version|Comment):[^\n\\]*)*[A-Za-z0-9+/=]{40}")


def _is_mixed(s):
    return bool(re.search(r"[a-z]", s) and re.search(r"[A-Z]", s) and re.search(r"[0-9]", s))


def _entropy(s):
    return -sum(n / len(s) * math.log(n / len(s), 2) for n in (s.count(c) for c in set(s)))


def _judge(rule, m, text):
    """None: not this kind of secret at all. "INFO": the right shape, but plainly a stand-in. Else the severity."""
    # The secret is a long group if the rule has one (`aws_secret = "<this>"`), else the whole match.
    # A short group is only a prefix alternative such as (AKIA|ASIA).
    value = max((g for g in m.groups() if g and len(g) >= 16), key=len, default=m.group(0))
    if rule.get("file_needs") and not re.search(rule["file_needs"], text):
        return None
    if rule.get("pem"):
        return rule["severity"] if _PEM_BODY.match(text, m.end()) else "INFO"
    if rule.get("db_url"):
        password, host = m.groups()
        if "." not in host or host.startswith("127.") or host == "0.0.0.0":
            return "INFO"  # a local or compose-internal database
        return "INFO" if _DB_DUMMY.search(password) or PLACEHOLDER.search(password + " " + host) else rule["severity"]
    if rule.get("mixed") and not _is_mixed(value):
        return None
    if rule.get("random") and (not re.search(r"[0-9]", value) or _entropy(value) < 3.5):
        return None
    return "INFO" if PLACEHOLDER.search(value) or len(set(value)) < 8 else rule["severity"]


def _line_no(text, pos):
    return text.count("\n", 0, pos) + 1


def _context(masked, pos, matched, span=40):
    """What comes before the match on its line, then the redacted match. Nothing after it is shown:
    the line after a private key header is the key. `masked` has every match blanked out, so a
    second secret on the same line is not shown either."""
    start = max(masked.rfind("\n", 0, pos) + 1, pos - span)
    # Long unbroken runs may be a secret no rule knows, or a line of a private key.
    return re.sub(r"[A-Za-z0-9+/=_\-]{16,}", "***", masked[start:pos]) + _redact(matched)


def _has_context(text, pos, terms):
    """Look backward up to 60 chars for any of the context terms (lowercase)."""
    if not terms:
        return True
    window = text[max(0, pos - 80): pos].lower()
    return any(t.lower() in window for t in terms)


def _redact(s):
    """Enough to recognise the secret, not to use it. Short ones show no ending."""
    s = s.replace("\n", " ")
    if len(s) <= 8:
        return "***"
    return s[:4] + "***" + (s[-4:] if len(s) >= 24 else "")


def _mask(text):
    out = list(text)
    for rule in RULES:
        for m in re.finditer(rule["regex"], text):
            for i in range(m.start(), m.end()):
                if out[i] != "\n":
                    out[i] = "*"
    return "".join(out)


def scan(text):
    findings = []
    masked = None
    for rule in RULES:
        try:
            for m in re.finditer(rule["regex"], text):
                matched = m.group(0)
                # context filter (e.g., ethereum private key needs 'private' word nearby)
                if rule.get("context_terms"):
                    if not _has_context(text, m.start(), rule["context_terms"]):
                        continue
                severity = _judge(rule, m, text)
                if severity is None:
                    continue
                if masked is None:
                    masked = _mask(text)
                findings.append({
                    "rule": rule["id"],
                    "name": rule["name"],
                    "severity": severity,
                    "line": _line_no(text, m.start()),
                    "matched": _redact(matched),
                    "context": _context(masked, m.start(), matched),
                })
        except re.error:
            continue

    score = min(100, sum(SEV_WEIGHT.get(f["severity"], 0) for f in findings))
    if score >= 30:
        risk = "CRITICAL"
    elif score >= 15:
        risk = "HIGH"
    elif score >= 8:
        risk = "MEDIUM"
    elif score > 0:
        risk = "LOW"
    else:
        risk = "SAFE"

    real = [f for f in findings if f["severity"] != "INFO"]
    summary = ("%d possible secrets across %d rules" % (len(real), len(set(f["rule"] for f in real)))
               if real else "No secrets detected")
    if len(real) < len(findings):
        summary += "; %d placeholders or examples" % (len(findings) - len(real))
    return {
        "risk_level": risk,
        "risk_score": score,
        "findings": findings,
        "summary": summary,
    }


# ────────────────────────────────────────────────────────
# MCP protocol
# ────────────────────────────────────────────────────────

TOOLS = [
    {
        "name": "scan",
        "description": (
            "Scan text content for leaked credentials and secrets. "
            "Detects AWS/GCP/GitHub/Stripe/OpenAI/Anthropic/Slack/Discord tokens, "
            "private keys (RSA/EC/OpenSSH/PGP), JWTs, npm/Docker tokens, and crypto wallet keys."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Text to scan"},
            },
            "required": ["content"],
        },
    },
    {
        "name": "scan_file",
        "description": "Scan a local file for leaked credentials and secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute path to file"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "scan_directory",
        "description": (
            "Scan a directory recursively for leaked credentials. "
            "Skips .git, node_modules, __pycache__, dist, build by default."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute path to directory"},
                "extensions": {
                    "type": "string",
                    "description": "Comma-separated extensions (default: scan all text-ish files)",
                    "default": "",
                },
            },
            "required": ["path"],
        },
    },
]

DEFAULT_SKIP = {".git", "node_modules", "__pycache__", "dist", "build", ".venv", "venv", ".next", ".cache", "target"}
KEY_NAMES = {".npmrc", ".pypirc", ".netrc", ".pgpass", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials"}
TEXT_EXTS = {".pem", ".key", ".ipynb", ".properties", ".vue", ".svelte", ".mjs", ".cjs", ".tfvars", ".py", ".js", ".ts", ".tsx", ".jsx", ".rb", ".go", ".java", ".php", ".sh", ".yaml", ".yml",
             ".json", ".env", ".md", ".txt", ".rs", ".cpp", ".c", ".h", ".hpp", ".kt", ".swift", ".sql",
             ".tf", ".hcl", ".toml", ".ini", ".cfg", ".conf", ".xml", ".html", ".css"}


def format_report(result, path=None):
    lines = []
    risk = result["risk_level"]
    score = result["risk_score"]
    icons = {"INFO": "i", "CRITICAL": "X", "HIGH": "!", "MEDIUM": "*", "LOW": ".", "SAFE": "OK"}
    icon = icons.get(risk, "?")
    header = "[%s] RISK: %s (score %d/100)" % (icon, risk, score)
    if path:
        header += " — %s" % path
    lines.append(header)
    lines.append("  " + result["summary"])
    lines.append("")
    for f in result["findings"]:
        sev = f["severity"]
        lines.append("  [%s] %s (line %d) rule=%s" % (sev, f["name"], f["line"], f["rule"]))
        lines.append("    match: %s" % f["matched"])
        lines.append("    > %s" % f["context"])
        lines.append("")
    return "\n".join(lines)


def handle_scan(args):
    content = args.get("content", "")
    if not content.strip():
        return {"isError": True, "content": [{"type": "text", "text": "Error: empty content"}]}
    result = scan(content)
    return {"content": [{"type": "text", "text": format_report(result)}]}


def handle_scan_file(args):
    path = args.get("path", "")
    if not path or not os.path.isfile(path):
        return {"isError": True, "content": [{"type": "text", "text": "Error: file not found: %s" % path}]}
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except Exception as e:
        return {"isError": True, "content": [{"type": "text", "text": "Read error: %s" % e}]}
    result = scan(content)
    return {"content": [{"type": "text", "text": format_report(result, path=path)}]}


def handle_scan_directory(args):
    path = args.get("path", "")
    if not path or not os.path.isdir(path):
        return {"isError": True, "content": [{"type": "text", "text": "Error: dir not found: %s" % path}]}

    exts_arg = (args.get("extensions") or "").strip()
    if exts_arg:
        allowed = {"." + e.strip().lstrip(".") for e in exts_arg.split(",")}
    else:
        allowed = TEXT_EXTS

    reports = []
    total_findings = files_scanned = 0
    for full, r in scan_tree(path, allowed):
        files_scanned += 1
        if r["findings"]:
            total_findings += len(r["findings"])
            reports.append(format_report(r, path=full))

    summary = "Scanned %d files. %d had findings. Total findings: %d." % (
        files_scanned, len(reports), total_findings)
    body = summary + "\n\n" + ("\n\n".join(reports) if reports else
                               "Nothing found." if files_scanned else "Nothing was scanned.")
    return {"content": [{"type": "text", "text": body}]}


def scan_tree(path, allowed=None):
    """Yield (file, result) for every text file under path, or for path itself."""
    allowed = allowed or TEXT_EXTS
    if os.path.isfile(path):
        walk = [(os.path.dirname(path), [], [os.path.basename(path)])]
    else:
        walk = os.walk(path)
    for root, dirs, files in walk:
        dirs[:] = sorted(d for d in dirs if d not in DEFAULT_SKIP)
        for fname in sorted(files):
            full = os.path.join(root, fname)
            wanted = (full == path or os.path.splitext(fname)[1].lower() in allowed
                      or fname.startswith(".env") or fname in KEY_NAMES)
            if not wanted or not os.path.isfile(full):
                continue
            try:
                with open(full, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(2 * 1024 * 1024)  # cap 2MB per file
            except OSError:
                continue
            yield full, scan(content)


def cli(argv):
    """Exit codes: 0 nothing HIGH or above, 2 a HIGH or CRITICAL secret, 1 nothing could be scanned."""
    for stream in (sys.stdout, sys.stderr):  # a Windows pipe is cp1252: a non-Latin path would crash the report
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    import argparse
    ap = argparse.ArgumentParser(prog="secrets-audit", description="Find leaked credentials in files. "
                                 "Without arguments this is an MCP server on stdio.")
    ap.add_argument("--path", required=True, help="file or directory")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)
    scanned = list(scan_tree(args.path))
    if not scanned:
        sys.stderr.write("secrets-audit: nothing to scan at %s\n" % args.path)
        return 1
    found = [(p, r) for p, r in scanned if r["findings"]]
    if args.json:
        print(json.dumps({"version": VERSION, "files_scanned": len(scanned),
                          "files": [dict(r, path=p) for p, r in found]}, indent=1))
    else:
        for p, r in found:
            print(format_report(r, path=p))
        print("Scanned %d files. %d had findings." % (len(scanned), len(found)))
    bad = any(f["severity"] in ("HIGH", "CRITICAL") for _, r in found for f in r["findings"])
    return 2 if bad else 0


HANDLERS = {
    "scan": handle_scan,
    "scan_file": handle_scan_file,
    "scan_directory": handle_scan_directory,
}


def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def handle_request(req):
    method = req.get("method")
    params = req.get("params") or {}
    rid = req.get("id")

    if method == "initialize":
        return {
            "jsonrpc": "2.0", "id": rid,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": VERSION},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        h = HANDLERS.get(name)
        if not h:
            return {"jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32601, "message": "Unknown tool: %s" % name}}
        try:
            result = h(args)
            return {"jsonrpc": "2.0", "id": rid, "result": result}
        except Exception as e:
            return {"jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32603, "message": "Tool error: %s" % e}}
    if rid is not None:
        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601, "message": "Method not found: %s" % method}}
    return None


def main():
    if len(sys.argv) > 1:
        sys.exit(cli(sys.argv[1:]))
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_request(req)
        if resp is not None:
            send(resp)


if __name__ == "__main__":
    main()
