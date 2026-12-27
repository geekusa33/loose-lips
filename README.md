# Loose Lips

A Chainguard Check that stops credentials from reaching your main branch, **including the ones that leak through your logs**.

Most secret scanners look for keys sitting in code. Loose Lips does that for every common credential type, and also catches the quieter leak: a token, password or header that gets written to a log, where it is copied to every log pipeline and kept for months.

It shows up on pull requests as `presubmit / loose-lips / scan`.

## What it catches

| Kind | Examples |
|---|---|
| Cloud and API keys | AWS access keys and secret keys, GCP service account files, Azure storage keys, Google, OpenAI, Anthropic, Hugging Face, Stripe, SendGrid, Twilio, Telegram, DigitalOcean, Shopify |
| Source and package tokens | GitHub, GitLab, npm, PyPI, Docker Hub, `.npmrc` auth tokens |
| Chat webhooks | Slack tokens and webhooks, Discord webhooks |
| Keys and tokens | PEM private keys, kubeconfig client keys and tokens, JWTs, Basic and Bearer auth headers |
| Passwords | Connection strings with a password in them (Postgres, MySQL, MongoDB, Redis, AMQP, Snowflake, HTTP), and any `password` / `secret` / `api_key` style variable set to a literal |
| Secrets in logs | `print`, `logger.*`, `console.*`, `fmt.Print*`, `log.*`, `System.out`, `puts` and friends logging a password, token, key, cookie, session ID or card number; dumping `os.environ`, `process.env`, request headers or whole config objects |
| Renamed secrets in logs | `api = os.environ["STRIPE_KEY"]` then `log.info(f"... {api}")`: the variable name looks harmless, but Loose Lips remembers it was loaded from a secret and flags the log line |
| Secrets in CI and shell | `set -x`, `echo $TOKEN`, `env` / `printenv`, verbose `curl` with an Authorization header |
| Risky handling | Committed `.env` files, Terraform creating long-lived `aws_iam_access_key` resources |

Every finding points to the file and line, shows a masked preview (never the secret itself), and says how to fix it in words a coding agent can act on.

## How it decides

- **Only new lines.** On a pull request it reads `CHAINGUARD_BASE_REVISION` and scans only the lines the PR adds, so old debt doesn't bury new problems. Without a base it scans every tracked file.
- **Ignores placeholders.** `your_api_key`, `changeme`, `${DB_PASSWORD}`, `os.environ[...]`, `process.env.X` and similar pass.
- **Ignores safe logging.** `logger.info("password reset email sent")`, `bool(token)`, `mask(key)` and `redact(...)` pass.
- **Softer on test data.** Generic matches under `tests/`, `fixtures/`, `examples/` and `docs/` are warnings, not failures.
- **Passes quietly** when the PR adds nothing to scan.
- **No network access.** Python standard library only; nothing leaves the VM.

## Add it to your repo

```bash
cp -r .chainguard /path/to/your/repo/
```

That copies `.chainguard/ci/loose-lips.yaml` and the scanner in `.chainguard/loose-lips/`. Files you already have in `.chainguard/ci/` stay as they are. If your repo uses a single `.chainguard/ci.yaml` instead, copy `loose-lips.yaml` to `.chainguard/loose-lips.yaml` and the `loose-lips/` folder beside it.

Then run `chainctl checks validate .` and open a pull request.

### What you might change

- **Start report-only:** add `advisory: true` to the `scan` check.
- **False positive on one line:** add a `loose-lips:ignore` comment on that line.
- **Skip paths:** list globs in a `.looselipsignore` file at the repo root (one per line).
- **Packages:** the check installs `bash`, `git` and `python-3.13` from Wolfi. It needs no egress hosts.

## Run it locally

```bash
CHAINGUARD_BASE_REVISION=origin/main python3 .chainguard/loose-lips/scan.py
```

A JSON report for agents is written to `/var/tmp/loose-lips.json` (override with `LOOSE_LIPS_REPORT`).

## Tests

```bash
python3 -m unittest discover tests
```

Fake secrets in the tests are assembled at runtime, so the repo itself contains nothing that looks like a real credential.

## Credits

Built for the WeMakeDevs x Chainguard Checkmate hackathon. Output format follows the annotation and summary pattern in [erikaheidi/checks-examples](https://github.com/erikaheidi/checks-examples) (`security/semgrep-gitleaks-osv`). Written with help from an AI coding assistant; every rule was reviewed and tested.

## License

MIT
