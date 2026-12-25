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

GH = "ghp_" + "Ab1" * 12
AWS = "AKIA" + "QWERTYUIOPASDFGH"
PEM = "-----BEGIN RSA PRIVATE KEY-----"
BODY = "MIIEowIBAAKCAQEAfakefakefakefakefakefake"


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
