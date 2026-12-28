"""Tests for Loose Lips. Fake secrets are assembled at runtime so this file
never contains a string that looks like a real credential."""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
SCAN = os.path.join(HERE, "..", ".chainguard", "loose-lips", "scan.py")
spec = importlib.util.spec_from_file_location("scan", SCAN)
scan = importlib.util.module_from_spec(spec)
sys.modules["scan"] = scan
spec.loader.exec_module(scan)

J = "".join
FAKE_AWS_ID = J(["AKIA", "Q3EGRSZ7TNXW5LKD"])
FAKE_GH = J(["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z5A"])
FAKE_OPENAI = J(["sk-proj-", "T9x2Lq7Vb3Nm8Kc4Rz6Wy1Pd5Hs0Jf2Ga7Ue"])
FAKE_STRIPE = J(["sk_", "live_", "51HxQ2bL8kR4mP7vT3nW9yZ6c"])
FAKE_SLACK = J(["xox", "b-", "2847561930-9384756102-Zq8Rt5Yu2Io9Pa"])
FAKE_GOOGLE = J(["AIza", "SyB7x9Lq2Vt5Nm8Kc4Rz6Wy1Pd5Hs0Jf2Ga"])
PEM = J(["-----BEGIN ", "RSA PRIVATE KEY-----"])


def rules(path, text):
    return [f.rule for f in scan.scan_line(path, 1, text)]


class CredentialTests(unittest.TestCase):
    def test_catches_known_formats(self):
        self.assertIn("aws-access-key-id", rules("a.py", f'KEY = "{FAKE_AWS_ID}"'))
        self.assertIn("github-token", rules("a.js", f"const t = '{FAKE_GH}'"))
        self.assertIn("openai-key", rules("a.py", f'client = OpenAI(api_key="{FAKE_OPENAI}")'))
        self.assertIn("stripe-live-key", rules("a.rb", f'Stripe.api_key = "{FAKE_STRIPE}"'))
        self.assertIn("slack-token", rules("a.yml", f"token: {FAKE_SLACK}"))
        self.assertIn("google-api-key", rules("a.ts", f'const k = "{FAKE_GOOGLE}"'))
        self.assertIn("private-key", rules("id_rsa", PEM))

    def test_connection_string(self):
        self.assertIn("url-with-password",
                      rules("settings.py", 'DB = "postgres://app:Hunter2xyz@db.internal:5432/prod"'))

    def test_generic_assignment(self):
        self.assertIn("generic-secret-assignment", rules("config.py", 'DB_PASSWORD = "q8Vf2!nLz0Rk"'))

    def test_placeholders_and_env_refs_pass(self):
        self.assertEqual([], rules("config.py", 'DB_PASSWORD = os.environ["DB_PASSWORD"]'))
        self.assertEqual([], rules("config.py", 'api_key = "your_api_key"'))
        self.assertEqual([], rules("config.yml", "password: ${DB_PASSWORD}"))
        self.assertEqual([], rules("a.py", 'url = "postgres://app:${PGPASSWORD}@db/prod"'))

    def test_inline_ignore(self):
        self.assertEqual([], rules("a.py", f'KEY = "{FAKE_AWS_ID}"  # loose-lips:ignore'))

    def test_terraform_long_lived_key(self):
        self.assertIn("terraform-iam-access-key", rules("main.tf", 'resource "aws_iam_access_key" "ci" {'))


class LogLeakTests(unittest.TestCase):
    def test_python(self):
        self.assertIn("log-secret", rules("a.py", 'logger.info(f"login ok user={user} pw={password}")'))
        self.assertIn("log-secret", rules("a.py", "print(api_key)"))
        self.assertIn("log-dump", rules("a.py", "logging.debug(os.environ)"))

    def test_js_go_java(self):
        self.assertIn("log-secret", rules("a.js", "console.log(`token: ${token}`)"))
        self.assertIn("log-dump", rules("a.js", "console.log(req.headers)"))
        self.assertIn("log-secret", rules("a.go", 'log.Printf("auth %s", authHeader, clientSecret)'))
        self.assertIn("log-secret", rules("A.java", 'System.out.println("pwd=" + password);'))

    def test_shell_and_ci(self):
        self.assertIn("shell-xtrace", rules("deploy.sh", "set -euxo pipefail"))
        self.assertIn("echo-secret", rules(".github/workflows/ci.yml", '      - run: echo "$NPM_TOKEN"'))
        self.assertIn("curl-verbose-auth", rules("x.sh", 'curl -v -H "Authorization: Bearer $T" https://api'))

    def test_safe_logs_pass(self):
        self.assertEqual([], rules("a.py", 'logger.info("password reset email sent")'))
        self.assertEqual([], rules("a.py", 'logger.info("token present: %s", bool(token))'))
        self.assertEqual([], rules("a.py", 'logger.info("key=%s", mask(api_key))'))
        self.assertEqual([], rules("a.js", "console.log('Token refreshed')"))
        self.assertEqual([], rules("a.sh", 'echo "${NPM_TOKEN:+set}" > /dev/null # loose-lips:ignore'))


class TaintTests(unittest.TestCase):
    def test_renamed_secret_logged(self):
        tainted = {"api": 2}
        f = scan.scan_line("billing.py", 3, 'logging.info(f"charging with {api}")', tainted)
        self.assertEqual(["log-secret"], [x.rule for x in f])

    def test_taint_source_detection(self):
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as fh:
            fh.write('import os\napi = os.environ["STRIPE_KEY"]\nregion = os.environ["AWS_REGION"]\n')
        try:
            self.assertEqual({"api": 2}, scan.tainted_names(fh.name))
        finally:
            os.unlink(fh.name)


class EndToEnd(unittest.TestCase):
    def run_git(self, d, *a):
        subprocess.run(["git", *a], cwd=d, check=True, capture_output=True)

    def test_diff_mode_only_flags_new_lines(self):
        with tempfile.TemporaryDirectory() as d:
            self.run_git(d, "init", "-q", "-b", "main")
            self.run_git(d, "config", "user.email", "t@t")
            self.run_git(d, "config", "user.name", "t")
            with open(os.path.join(d, "old.py"), "w") as f:
                f.write(f'OLD = "{FAKE_AWS_ID}"\n')  # pre-existing, should be ignored
            self.run_git(d, "add", ".")
            self.run_git(d, "commit", "-qm", "base")
            base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=d, capture_output=True, text=True).stdout.strip()
            with open(os.path.join(d, "app.py"), "w") as f:
                f.write("import logging\nlogging.info('hi')\nlogging.warning(f'secret={client_secret}')\n")
            self.run_git(d, "add", ".")
            self.run_git(d, "commit", "-qm", "pr")
            env = dict(os.environ, CHAINGUARD_BASE_REVISION=base, LOOSE_LIPS_REPORT=os.path.join(d, "r.json"))
            p = subprocess.run([sys.executable, os.path.abspath(SCAN)], cwd=d, env=env, capture_output=True, text=True)
            self.assertEqual(1, p.returncode, p.stdout + p.stderr)
            self.assertIn("file=app.py,line=3", p.stdout)
            self.assertNotIn("old.py", p.stdout)

    def test_empty_pr_passes(self):
        with tempfile.TemporaryDirectory() as d:
            self.run_git(d, "init", "-q", "-b", "main")
            self.run_git(d, "config", "user.email", "t@t")
            self.run_git(d, "config", "user.name", "t")
            self.run_git(d, "commit", "-q", "--allow-empty", "-m", "base")
            env = dict(os.environ, CHAINGUARD_BASE_REVISION="HEAD", LOOSE_LIPS_REPORT=os.path.join(d, "r.json"))
            p = subprocess.run([sys.executable, os.path.abspath(SCAN)], cwd=d, env=env, capture_output=True, text=True)
            self.assertEqual(0, p.returncode, p.stdout)
            self.assertIn("skipped", p.stdout)


class RegressionTests(unittest.TestCase):
    """Bugs found by the planted-leak test (2026-12-28)."""

    def test_go_getenv_is_tainted(self):
        with tempfile.NamedTemporaryFile("w", suffix=".go", delete=False) as fh:
            fh.write('stripeKey := os.Getenv("STRIPE_SECRET_KEY")\n')
        try:
            self.assertIn("stripeKey", scan.tainted_names(fh.name))
        finally:
            os.unlink(fh.name)

    def test_inline_pem_assignment(self):
        self.assertIn("private-key", rules("a.py", 'SIGNING_KEY = """' + PEM))
        self.assertIn("private-key", rules("a.js", "const k = `" + PEM))

    def test_pem_mentioned_in_prose_is_ignored(self):
        self.assertNotIn("private-key", rules("a.py", "# look for " + PEM + " in files"))

    def test_no_duplicate_overlapping_findings(self):
        found = rules("a.py", f'OPENAI_KEY = "{FAKE_OPENAI}"')
        self.assertIn("openai-key", found)
        self.assertNotIn("generic-secret-assignment", found)


if __name__ == "__main__":
    unittest.main()
