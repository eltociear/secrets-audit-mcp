"""Offline tests: python3 -m unittest discover -s tests. Every credential here is made up."""
import filecmp
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import server  # noqa: E402

# Assembled here so that no scanner, ours included, sees a whole key in this file.
R = "k7Qz2mXv9LpT4wRb8NcY5hJd3GsF6aKe1UtWq0VnBoZiMrHxPyCuDgEfSjAl"
HEX = "0a9f3c1b7ae05d2846e1c4b83f7920d6" + "a51b9e27f30c84da65f1b2e39c7a4d80"
GH = "ghp_" + R[:36]
AWS = "AKIA" + "QWERTYUIOPASDFGH"
PEM = "-----BEGIN RSA PRIVATE KEY-----"
BODY = "MIIEowIBAAKCAQEA" + R[:48]


class NoLeak(unittest.TestCase):
    def dump(self, text):
        r = server.scan(text)
        self.assertTrue(r["findings"])
        return json.dumps(r) + server.format_report(r)

    def test_secret_is_not_in_the_report(self):
        self.assertNotIn(GH, self.dump('x\ntoken = "%s"\n' % GH))

    def test_second_secret_on_the_line_is_not_shown(self):
        out = self.dump("a=%s b=%s" % (GH, AWS))
        self.assertNotIn(GH, out)
        self.assertNotIn(AWS, out)
        self.assertNotIn(GH[8:30], out)

    def test_private_key_body_is_not_shown(self):
        self.assertNotIn(BODY[:12], self.dump(PEM + "\n" + BODY + "\n"))

    def test_short_secret_shows_no_ending(self):
        self.assertEqual(server._redact("abcdefghijkl"), "abcd***")

    def test_line_number_survives(self):
        self.assertEqual(server.scan("\n\nk=" + GH)["findings"][0]["line"], 3)


class Judgement(unittest.TestCase):
    def sev(self, text):
        return {f["rule"]: f["severity"] for f in server.scan(text)["findings"]}

    def test_every_rule_fires_on_a_realistic_value(self):
        """One made-up value per rule. A rule that calls it a placeholder would hide real leaks."""
        pem = "-----BEGIN %s-----\n" + BODY
        uuid = "0a9f3c1b-7ae0-5d28-46e1-c4b83f7920d6"
        samples = {
            "aws_access_key_id": "AKIA" + "Q7W2ERT9YUI4OPAS", "aws_secret_key": 'aws_secret_access_key = "%s"' % R[:40],
            "gcp_api_key": "AIza" + R[:35],
            "gcp_service_account": '{"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----\\n%s"}' % BODY,
            "github_pat": GH, "github_oauth": "gho_" + R[:36], "github_app": "ghs_" + R[:36],
            "github_refresh": "ghr_" + R[:36], "github_fine_pat": "github_pat_" + (R + R[::-1])[:82],
            "stripe_secret_key": "sk_" + "live_" + R[:30], "stripe_restricted_key": "rk_" + "live_" + R[:30],
            "stripe_test_key": "sk_" + "test_" + R[:30],
            "slack_bot_token": "xoxb-" + "5829301746-5829301747-" + R[:24],
            "slack_user_token": "xoxp-" + "5829301746-5829301747-5829301748-" + R[:32],
            "slack_webhook": "https://hooks.slack.com/services/" + "T0A9F3C1B/B7AE05D28/" + R[:24],
            "slack_app_token": "xapp-1-" + "A0A9F3C1B-5829301746-" + HEX,
            "openai_key": "sk-proj-" + R[:48], "anthropic_key": "sk-ant-api03-" + R + R[::-1][:30],
            "huggingface_token": "hf_" + R[:34], "replicate_token": "r8_" + R[:37], "openrouter_key": "sk-or-v1-" + HEX,
            "groq_key": "gsk_" + R[:52], "xai_key": "xai-" + (R + R[::-1])[:80], "perplexity_key": "pplx-" + R[:48],
            "heroku_api_key": "HEROKU_API_KEY=" + uuid, "digitalocean_token": "dop_v1_" + HEX,
            "cloudflare_api_token": "CF_API_TOKEN=" + R[:40], "twilio_sid": "AC" + HEX[:32],
            "sendgrid_key": "SG." + R[:22] + "." + R[:43], "mailgun_key": "key-" + HEX[:32],
            "rsa_private_key": pem % "RSA PRIVATE KEY", "ec_private_key": pem % "EC PRIVATE KEY",
            "openssh_private": pem % "OPENSSH PRIVATE KEY", "pgp_private": pem % "PGP PRIVATE KEY BLOCK",
            "generic_private_key": pem % "PRIVATE KEY", "ethereum_private_key": "PRIVATE_KEY=0x" + HEX,
            "alchemy_api_key": "ALCHEMY_KEY=" + R[:32], "infura_project_id": "https://mainnet.infura.io/v3/" + HEX[:32],
            "jwt_token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9." + R[:43],
            "generic_secret_assign": 'password = "%s"' % R[:24], "npm_token": "npm_" + R[:36],
            "pypi_token": "pypi-AgEIcHlwaS5vcmcC" + R, "gitlab_pat": "glpat-" + R[:20],
            "google_oauth_secret": "GOCSPX-" + R[:28], "notion_token": "ntn_" + R[:46], "linear_key": "lin_api_" + R[:40],
            "shopify_token": "shpat_" + HEX[:32], "databricks_token": "dapi" + HEX[:32],
            "supabase_secret_key": "sb_secret_" + R[:31],
            "database_url": "postgresql://app:" + R[:16] + "@db.acme-prod.net/main",
            "docker_hub_pat": "dckr_pat_" + R[:27], "telegram_bot_token": "5829301746:AA" + R[:33],
            "discord_bot_token": "M" + R[:23] + "." + R[:6] + "." + R[:38],
            "discord_webhook": "https://discord.com/api/webhooks/" + "582930174658293017/" + R + R[:8],
        }
        self.assertEqual(set(samples), {r["id"] for r in server.RULES})
        for rule in server.RULES:
            got = self.sev(samples[rule["id"]])
            self.assertEqual(got.get(rule["id"]), rule["severity"], rule["id"])
        self.assertEqual(self.sev('"-----BEGIN RSA PRIVATE KEY-----\\n%s"' % BODY), {"rsa_private_key": "HIGH"})

    def test_stand_ins_do_not_fail_a_scan(self):
        for text in ("AKIAIOSFODNN7EXAMPLE", "AIza" + "X" * 35, "sk-" + "abcdefghijklmnop1234567890ABCDEFGH",
                     PEM, "Look for `%s` in files" % PEM, "postgres://user:password@localhost:5432/app",
                     "postgresql://user:password@db.host.com/app", "mysql://app:${DB_PASSWORD}@db.acme.net/x",
                     'token = "YOUR_ACCESS_TOKEN_HERE_123"', '{"type": "service_account"}',
                     "sk-fading-circle-container-element-wrapper"):
            self.assertLessEqual(set(self.sev(text).values()), {"INFO"}, text[:30])

    def test_a_commit_hash_is_not_an_aws_key(self):
        self.assertNotIn("aws_secret_key", self.sev('aws_secret = "%s"' % HEX[:40]))

    def test_one_key_is_reported_once(self):
        for text in (PEM + "\n" + BODY, "sk-ant-api03-" + R + R[::-1][:30], "sk-or-v1-" + HEX):
            self.assertEqual(len(self.sev(text)), 1, text[:20])


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "server.py")] + list(args),
                              capture_output=True, text=True, encoding="utf-8")

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self.run_cli("--path", d).returncode, 1)
            self.assertEqual(self.run_cli("--path", os.path.join(d, "nope")).returncode, 1)
            with open(os.path.join(d, "a.py"), "w") as f:
                f.write("x = 1\n")
            self.assertEqual(self.run_cli("--path", d).returncode, 0)
            with open(os.path.join(d, ".env.local"), "w") as f:
                f.write("K=" + GH + "\n")
            p = self.run_cli("--path", d, "--json")
            self.assertEqual(p.returncode, 2)
            self.assertEqual(json.loads(p.stdout)["files_scanned"], 2)
            self.assertNotIn(GH, p.stdout)

    def test_report_survives_a_windows_pipe(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "\u9375.py"), "w") as f:
                f.write("K=" + GH + "\n")
            p = subprocess.run([sys.executable, os.path.join(ROOT, "server.py"), "--path", d], capture_output=True,
                               env=dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONUTF8="0"))
            self.assertEqual(p.returncode, 2, p.stderr)

    def test_mcp_still_works(self):
        req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "scan", "arguments": {"content": "k=" + GH}}}
        p = subprocess.run([sys.executable, os.path.join(ROOT, "server.py")], input=json.dumps(req) + "\n",
                           capture_output=True, text=True, encoding="utf-8")
        text = json.loads(p.stdout)["result"]["content"][0]["text"]
        self.assertIn("GitHub Personal Access Token", text)
        self.assertNotIn(GH, text)


class Docs(unittest.TestCase):
    def read(self, *parts):
        with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
            return f.read()

    def test_rule_count(self):
        for f in ("README.md", "docs/index.md", "package.json", "Dockerfile"):
            for n in re.findall(r"(\d+)\+? (?:provider )?rules", self.read(*f.split("/"))):
                self.assertEqual(int(n), len(server.RULES), f)

    def test_skill_copy_and_command(self):
        self.assertTrue(filecmp.cmp(os.path.join(ROOT, "server.py"),
                                    os.path.join(ROOT, "skills", "secrets-audit", "scripts", "secrets_audit.py"), False))
        text = self.read("skills", "secrets-audit", "SKILL.md")
        allowed = re.search(r"Bash\((python3 .*) \*\)", text).group(1)
        for c in [x for x in text.splitlines() if x.startswith("python3 ")]:
            self.assertTrue(c.startswith(allowed + " "), c)

    def test_versions(self):
        self.assertEqual(json.loads(self.read("package.json"))["version"], server.VERSION)
        self.assertEqual(json.loads(self.read(".claude-plugin", "plugin.json"))["version"], server.VERSION)


if __name__ == "__main__":
    unittest.main()
