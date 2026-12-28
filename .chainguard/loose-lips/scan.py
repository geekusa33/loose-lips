#!/usr/bin/env python3
"""Loose Lips: catch credentials of every type, and secrets that leak into logs,
in the lines a pull request adds.

Standard library only. Prints GitHub-style annotations that Chainguard Checks
shows on the diff, a summary block, and a JSON report for coding agents.

Exit codes: 0 = clean (or nothing to scan), 1 = findings, 2 = the scanner itself broke.
"""
from __future__ import annotations

import fnmatch
import json
import math
import os
import re
import subprocess
import sys
from dataclasses import dataclass, asdict

MAX_ANNOTATIONS = 50
MAX_FILE_BYTES = 1_000_000
REPORT_PATH = os.environ.get("LOOSE_LIPS_REPORT", "/var/tmp/loose-lips.json")
IGNORE_FILE = ".looselipsignore"
INLINE_IGNORE = "loose-lips:ignore"

SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tgz",
    ".jar", ".class", ".so", ".dll", ".exe", ".woff", ".woff2", ".ttf", ".mp4", ".mp3",
    ".lock", ".min.js", ".svg",
}
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum", "Cargo.lock", "poetry.lock", "uv.lock"}

# Values that are clearly placeholders, not real secrets.
PLACEHOLDER = re.compile(
    r"(?i)^(?:x{4,}|\*{3,}|changeme|change_me|example|sample|dummy|fake|test|testing|"
    r"placeholder|redacted|your[_-]?\w*|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|%\(?\w+\)?s?|"
    r"none|null|nil|true|false|password|secret|token|todo|tbd|\.\.\.)$"
)
OBVIOUS_FAKE = re.compile(r"(?i)example|abcdefgh|12345678|xxxxxx|0{8,}")
ENV_REF = re.compile(r"(?i)(os\.environ|os\.getenv|getenv\(|process\.env|env\(|\$\{?[A-Z_]{3,}\}?|"
                     r"System\.getenv|ENV\[|secrets\.|vault|ssm|secretsmanager|keyring)")


@dataclass
class Rule:
    id: str
    kind: str          # credential | log-leak | risky
    level: str         # error | warning
    pattern: re.Pattern
    title: str
    fix: str
    group: int = 0     # regex group holding the secret value, for placeholder/entropy checks
    min_entropy: float = 0.0


def R(id, kind, level, rx, title, fix, group=0, min_entropy=0.0, flags=0):
    return Rule(id, kind, level, re.compile(rx, flags), title, fix, group, min_entropy)


ROTATE = "Remove it, rotate it at the provider now (it is in git history), and load it from a secret store or environment variable."

CREDENTIAL_RULES = [
    R("aws-access-key-id", "credential", "error", r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b",
      "AWS access key ID", ROTATE + " Prefer short-lived role credentials over IAM user keys.", 1, 3.0),
    R("aws-secret-access-key", "credential", "error",
      r"(?i)aws.{0,20}?(?:secret|sk).{0,20}?['\"=:\s]+([A-Za-z0-9/+=]{40})\b",
      "AWS secret access key", ROTATE, 1, 3.5),
    R("private-key", "credential", "error", r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----",
      "Private key", "Remove the key, treat it as compromised, and issue a new one. Keep keys in a secret store or mounted at runtime."),
    R("gcp-service-account", "credential", "error", r"\"type\"\s*:\s*\"service_account\"",
      "Google Cloud service account key file", "Delete the key in IAM, remove the file, and use workload identity instead of key files."),
    R("github-token", "credential", "error", r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b",
      "GitHub token", ROTATE, 1),
    R("gitlab-token", "credential", "error", r"\b(glpat-[A-Za-z0-9_\-]{20,})\b", "GitLab token", ROTATE, 1),
    R("slack-token", "credential", "error", r"\b(xox[abposr]-[A-Za-z0-9-]{10,})\b", "Slack token", ROTATE, 1),
    R("slack-webhook", "credential", "error", r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)",
      "Slack incoming webhook URL", "Anyone with this URL can post to the channel. Regenerate it and store it as a secret.", 1),
    R("discord-webhook", "credential", "error", r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+)",
      "Discord webhook URL", "Delete and recreate the webhook, then store it as a secret.", 1),
    R("stripe-live-key", "credential", "error", r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b", "Stripe live secret key", ROTATE, 1),
    R("stripe-test-key", "credential", "warning", r"\b((?:sk|rk)_test_[A-Za-z0-9]{20,})\b",
      "Stripe test secret key", "Test keys can still read your test data. Move it to an environment variable.", 1),
    R("openai-key", "credential", "error", r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,})\b", "OpenAI API key", ROTATE, 1, 3.5),
    R("anthropic-key", "credential", "error", r"\b(sk-ant-[A-Za-z0-9_\-]{32,})\b", "Anthropic API key", ROTATE, 1),
    R("google-api-key", "credential", "error", r"\b(AIza[0-9A-Za-z_\-]{35})\b", "Google API key",
      ROTATE + " If it must ship to a browser, restrict it by referrer and API.", 1),
    R("huggingface-token", "credential", "error", r"\b(hf_[A-Za-z0-9]{30,})\b", "Hugging Face token", ROTATE, 1),
    R("npm-token", "credential", "error", r"\b(npm_[A-Za-z0-9]{36})\b", "npm access token", ROTATE, 1),
    R("pypi-token", "credential", "error", r"\b(pypi-[A-Za-z0-9_\-]{50,})\b", "PyPI API token", ROTATE, 1),
    R("dockerhub-token", "credential", "error", r"\b(dckr_pat_[A-Za-z0-9_\-]{20,})\b", "Docker Hub token", ROTATE, 1),
    R("digitalocean-token", "credential", "error", r"\b(do[opr]_v1_[a-f0-9]{64})\b", "DigitalOcean token", ROTATE, 1),
    R("shopify-token", "credential", "error", r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b", "Shopify token", ROTATE, 1),
    R("sendgrid-key", "credential", "error", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b", "SendGrid API key", ROTATE, 1),
    R("twilio-key", "credential", "error", r"\b(SK[0-9a-fA-F]{32})\b", "Twilio API key", ROTATE, 1, 3.0),
    R("telegram-bot-token", "credential", "error", r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})\b", "Telegram bot token", ROTATE, 1),
    R("azure-storage-key", "credential", "error", r"(?i)AccountKey=([A-Za-z0-9+/=]{60,})",
      "Azure storage account key", ROTATE + " Prefer managed identity or SAS tokens with short expiry.", 1),
    R("jwt", "credential", "warning", r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b",
      "JSON Web Token", "A real JWT grants access until it expires. Remove it; use a freshly minted token in tests.", 1),
    R("url-with-password", "credential", "error",
      r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|snowflake|https?|ftp|smtp)://[^\s:/@'\"]+:([^\s@/'\"]{3,})@[^\s'\"]+)",
      "Connection string with an embedded password", "Build the URL at runtime from an environment variable or secret store, not a literal.", 2),
    R("basic-auth-header", "credential", "error", r"(?i)authorization['\"]?\s*[:=,]\s*['\"]?basic\s+([A-Za-z0-9+/=]{12,})",
      "Hard-coded Basic auth header", "Those are base64 credentials, not encryption. Read them from a secret at runtime.", 1),
    R("bearer-literal", "credential", "error", r"(?i)['\"]bearer\s+([A-Za-z0-9_\-\.=]{20,})['\"]",
      "Hard-coded bearer token", ROTATE, 1, 3.5),
    R("npmrc-auth", "credential", "error", r"_auth(?:Token)?\s*=\s*([^\s$][^\s]{8,})", "Registry auth token in .npmrc",
      "Use `_authToken=${NPM_TOKEN}` and set NPM_TOKEN in CI.", 1),
    R("kubeconfig-key", "credential", "error", r"(?:client-key-data|client-certificate-data|token)\s*:\s*([A-Za-z0-9+/=_\-\.]{40,})",
      "Kubernetes credential in a kubeconfig", "Remove the kubeconfig from the repo and use short-lived credentials (exec plugin / OIDC).", 1, 3.5),
    R("generic-secret-assignment", "credential", "error",
      r"(?i)\b[\w.\-]*(?:password|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?key|auth[_\-]?token|access[_\-]?token|"
      r"client[_\-]?secret|private[_\-]?key|signing[_\-]?key|encryption[_\-]?key|credentials?)[\w.\-]*['\"]?\s*(?:=|:|:=|=>)\s*"
      r"(?:[rbuf]?['\"])([^'\"\s]{8,})['\"]",
      "Secret value assigned in code or config", "Read it from an environment variable or secret store; commit a placeholder instead.", 1, 3.3),
]

RISKY_RULES = [
    R("terraform-iam-access-key", "risky", "warning", r"resource\s+\"aws_iam_access_key\"",
      "Terraform creates a long-lived IAM access key",
      "Long-lived keys are the ones nobody remembers creating. Prefer IAM roles / OIDC federation; if you must, set a rotation owner."),
    
]
DOTENV_TITLE = "A .env file is committed"
DOTENV_FIX = "Add .env to .gitignore, commit a .env.example with placeholders, and rotate anything that was in it."

# ---- log-leak detection -------------------------------------------------------
LOG_CALL = re.compile(
    r"(?x)(?:\b(?:print|println|printf|fprintf|puts|pp|warn|error_log|var_dump|print_r|eprint|eprintln)!?\s*\("
    r"|\b(?:console|logger|logging|log|LOG|Log|_log|self\.log|this\.log|this\.logger|self\.logger|slog|zap|logrus|klog|glog|Logger)"
    r"\s*(?:\.\w+)*\.(?:log|debug|info|warn|warning|error|exception|critical|fatal|trace|print\w*|Debug\w*|Info\w*|Warn\w*|Error\w*|Fatal\w*|Print\w*)\s*\("
    r"|\bfmt\.(?:Print|Fprint|Sprint)\w*\s*\(|\bSystem\.(?:out|err)\.print\w*\s*\(|\bConsole\.Write\w*\s*\(|\bDebug\.Log\w*\s*\("
    r"|\bRails\.logger\.\w+|\bsyslog\s*\(|\bt\.Log\w*\s*\()"
)
SENSITIVE_ID = re.compile(
    r"(?i)(?<![a-z])(password|passwd|pwd|passphrase|secret|client_?secret|token|api_?key|apikey|access_?key|private_?key|"
    r"credentials?|creds|auth(?:orization)?_?header|authorization|bearer|cookie|session_?id|sessionid|ssn|"
    r"social_?security|card_?number|credit_?card|cvv|cvc|pin_?code|otp|mfa_?code|connection_?string|conn_?str|dsn)"
)
DUMP_ALL = re.compile(
    r"(?i)(os\.environ\b(?!\.get|\[)|process\.env\b(?!\.\w)|System\.getenv\(\s*\)|request\.(?:headers|META|cookies)\b|"
    r"req\.(?:headers|cookies)\b|\bheaders\b\s*\)|\bconfig\b\s*\)|\bsettings\b\s*\)|\bctx\.Request\.Header\b|r\.Header\b|\benv\b\s*\))"
)
REDACTED = re.compile(r"(?i)(redact|mask|sanitiz|scrub|obfuscat|\*{3,}|hash|sha256|len\(|length|\.length|is_?set|present|exists|bool\(|!!|\bhas_|\bif\b)")
SHELL_X = re.compile(r"^\s*set\s+-[a-wyz]*x")
CURL_VERBOSE_AUTH = re.compile(r"(?i)\bcurl\b.*\s(?:-v|--verbose|--trace\S*)\b.*(?:authorization|-u\s|--user\s|token)")
SHELL_ECHO_SECRET = re.compile(r"(?i)\b(?:echo|printf)\b[^#\n]*\$\{?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL)[A-Z0-9_]*\}?")
PRINTENV = re.compile(r"^\s*(?:-\s*)?(?:run:\s*)?(?:env|printenv|set)\s*(?:\||$|>)")

STRING_LIT = re.compile(r"""(?P<q>[fFbBrRuU]{0,2})(?P<d>'''|\"\"\"|'|"|`)(?P<body>.*?)(?P=d)""")
INTERP = re.compile(r"\$\{([^}]*)\}|\{([^{}]*)\}|#\{([^}]*)\}|\$([A-Za-z_]\w*)")


def code_part(line: str) -> str:
    """Return the line with string-literal text removed but interpolations kept,
    so 'password reset email sent' is ignored and f'pw={password}' is not."""
    def repl(m):
        body = m.group("body")
        prefix = m.group("q").lower()
        delim = m.group("d")
        keep = []
        interpolating = "f" in prefix or delim == "`" or delim == '"'
        if interpolating:
            for g in INTERP.finditer(body):
                keep.append(next(x for x in g.groups() if x is not None))
        return " " + " ".join(keep) + " "
    return STRING_LIT.sub(repl, line)


def log_leak(line: str, path: str, tainted=None):
    """Return (rule_id, title, fix) if the line logs something sensitive."""
    low = path.lower()
    is_shell = low.endswith((".sh", ".bash", ".zsh", "dockerfile", ".yml", ".yaml", "makefile")) or "/.github/" in low
    if is_shell:
        if SHELL_X.search(line):
            return ("shell-xtrace", "`set -x` prints every command, including expanded secrets, to the log",
                    "Remove `set -x`, or wrap only the safe section in `set -x` / `set +x`.")
        if CURL_VERBOSE_AUTH.search(line):
            return ("curl-verbose-auth", "Verbose curl prints the Authorization header to the log",
                    "Drop -v/--trace on authenticated calls, or use --trace-ascii to a file that is not uploaded.")
        if SHELL_ECHO_SECRET.search(line):
            return ("echo-secret", "A secret variable is echoed to the log",
                    "Don't print it. If you need proof it is set, print `${VAR:+set}`.")
        if PRINTENV.search(line):
            return ("print-env", "Dumping the whole environment prints every secret in it",
                    "Print only the variables you need, by name.")
    if not LOG_CALL.search(line):
        return None
    if REDACTED.search(line):
        return None
    call = line[LOG_CALL.search(line).start():]
    if DUMP_ALL.search(call):
        return ("log-dump", "Logging a whole environment, header set, or config object",
                "Log the specific, non-sensitive fields you need, or pass the object through a redaction filter first.")
    code = code_part(call)
    m = SENSITIVE_ID.search(code)
    if not m and tainted:
        for w in WORD.findall(code):
            if w in tainted:
                return ("log-secret", f"`{w}` holds a secret (loaded on line {tainted[w]}) and is written to logs",
                        "Logs are copied to many systems and kept for a long time. Remove the value, or log a masked form such as the last 4 characters.")
    if m:
        return ("log-secret", f"Possible secret written to logs (`{m.group(1)}`)",
                "Logs are copied to many systems and kept for a long time. Remove the value, or log a masked form such as the last 4 characters.")
    return None


TAINT_SRC = re.compile(
    r"(?:^|[\s;,(])(?:const|let|var|final|val|my|local)?\s*\$?([A-Za-z_]\w*)\s*(?::\s*\w+\s*)?(?::=|=)(?!=)\s*"
    r"(?P<rhs>.*(?:environ|(?i:getenv)|process\.env|System\.getenv|ENV\[|secrets?\.|[Vv]ault|ssm|SecretsManager|keyring|get_secret|getSecret).*)$")
SENSITIVE_SRC = re.compile(r"(?i)(key|token|secret|pass|pwd|cred|auth|dsn|cookie|session|private)")
WORD = re.compile(r"[A-Za-z_]\w*")
# A PEM block assigned or passed inline, e.g. KEY = """-----BEGIN ... or key: "-----BEGIN ...
PEM_ASSIGN = re.compile(r"(?:=|:|\(|,)\s*[rRbBuUfF]{0,2}(?:'''|\"\"\"|['\"`])-----BEGIN")


def tainted_names(path: str):
    """Variables in this file that are loaded from a secret source (env var, secret store)
    under a sensitive name, so logging them leaks a secret even if the variable is called `api`."""
    names = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                m = TAINT_SRC.search(line)
                if m and SENSITIVE_SRC.search(m.group("rhs")):
                    names[m.group(1)] = i
    except OSError:
        pass
    return names


# ---- helpers --------------------------------------------------------------------
def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def mask(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return value[:4] + "…" + f"({len(value)} chars)"


def git(*args) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def load_ignores(root: str):
    pats = []
    p = os.path.join(root, IGNORE_FILE)
    if os.path.exists(p):
        for ln in open(p, encoding="utf-8", errors="replace"):
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                pats.append(ln)
    return pats


def ignored(path: str, pats) -> bool:
    if path in SKIP_FILES or os.path.basename(path) in SKIP_FILES:
        return True
    if any(path.lower().endswith(e) for e in SKIP_EXT):
        return True
    if path.startswith(".chainguard/loose-lips/"):
        return True  # the scanner's own rules
    return any(fnmatch.fnmatch(path, p) or fnmatch.fnmatch(path, p.rstrip("/") + "/*") for p in pats)


def added_lines(base: str):
    """Yield (path, line_no, text) for lines the PR adds relative to base."""
    out = git("diff", "--unified=0", "--no-color", "--no-ext-diff", "--diff-filter=AMR", f"{base}...HEAD")
    path, ln = None, 0
    for raw in out.splitlines():
        if raw.startswith("+++ "):
            path = raw[6:] if raw.startswith("+++ b/") else None
        elif raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            ln = int(m.group(1)) if m else 0
        elif raw.startswith("+") and path:
            yield path, ln, raw[1:]
            ln += 1


def all_lines(root: str):
    try:
        files = git("ls-files").splitlines()
    except Exception:
        files = []
        for d, dirs, fs in os.walk(root):
            dirs[:] = [x for x in dirs if x not in {".git", "node_modules", ".venv", "venv", "dist", "build", ".next", "__pycache__", "vendor", ".terraform"}]
            files += [os.path.relpath(os.path.join(d, f), root) for f in fs]
    for f in files:
        full = os.path.join(root, f)
        try:
            if os.path.getsize(full) > MAX_FILE_BYTES:
                continue
            with open(full, encoding="utf-8", errors="strict") as fh:
                for i, text in enumerate(fh, 1):
                    yield f, i, text.rstrip("\n")
        except (UnicodeDecodeError, OSError):
            continue  # binary or unreadable


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    kind: str
    level: str
    title: str
    fix: str
    preview: str = ""


CODE_EXT = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".scala", ".rb", ".php",
            ".cs", ".rs", ".swift", ".c", ".cc", ".cpp", ".h", ".sh", ".bash", ".zsh", ".ps1", ".yml", ".yaml",
            ".tf", ".groovy", ".lua", ".pl", ".ex", ".exs", ".dart", ".vue", ".svelte")
PROSE_EXT = (".md", ".rst", ".txt", ".adoc", ".html")
FIXTURE_DIR = re.compile(r"(?i)(^|/)(tests?|spec|__tests__|fixtures?|testdata|examples?|samples?|docs?)(/|$)")
IDENT_LIKE = re.compile(r"^[A-Z0-9_]+$|^[a-z]+(?:[_\-][a-z]+)+$|^(?:demo|old|new|fake|test|dummy|example|sample|mock|local|dev)[\W_]", re.I)
ONLY_IN = {
    "npmrc-auth": lambda p: os.path.basename(p) in (".npmrc", ".yarnrc", ".yarnrc.yml"),
    "kubeconfig-key": lambda p: p.endswith((".yaml", ".yml", "config", ".kubeconfig")),
    "gcp-service-account": lambda p: p.endswith(".json"),
}


def is_code(path):
    b = os.path.basename(path).lower()
    return path.lower().endswith(CODE_EXT) or b in ("dockerfile", "makefile", "jenkinsfile")


def scan_line(path: str, ln: int, text: str, tainted=None):
    if INLINE_IGNORE in text or len(text) > 5000:
        return []
    found = []
    seen_spans = []
    for rule in CREDENTIAL_RULES + RISKY_RULES:
        for m in rule.pattern.finditer(text):
            if any(a < m.end() and m.start() < b for a, b in seen_spans):
                continue
            if rule.id in ONLY_IN and not ONLY_IN[rule.id](path):
                continue
            if rule.id == "private-key" and not (
                    (text.lstrip(" '\"`+").startswith("-----BEGIN") or PEM_ASSIGN.search(text)) and
                    re.search(r"BEGIN[^-]*-----\s*(?:\\n|$|['\"`])", text)):
                continue
            value = m.group(rule.group) if rule.group else m.group(0)
            if rule.group:
                v = value.strip("'\"")
                if PLACEHOLDER.match(v) or ENV_REF.search(v) or OBVIOUS_FAKE.search(v):
                    continue
                if rule.min_entropy and entropy(v) < rule.min_entropy:
                    continue
            if rule.id == "generic-secret-assignment":
                v = value.strip("'\"")
                if ENV_REF.search(text) or IDENT_LIKE.search(v) or path.lower().endswith(PROSE_EXT):
                    continue
            seen_spans.append((m.start(), m.end()))
            level = rule.level
            if FIXTURE_DIR.search(path) and rule.id in ("generic-secret-assignment", "jwt", "url-with-password"):
                level = "warning"  # test data is often fake; still worth a look
            found.append(Finding(path, ln, rule.id, rule.kind, level, rule.title, rule.fix,
                                 mask(value) if rule.group else ""))
            break
    leak = log_leak(text, path, tainted) if is_code(path) else None
    if leak:
        rid, title, fix = leak
        found.append(Finding(path, ln, rid, "log-leak", "error", title, fix))
    return found


def esc(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace("::", ": :")


def main(argv) -> int:
    root = os.getcwd()
    base = os.environ.get("CHAINGUARD_BASE_REVISION") or (argv[1] if len(argv) > 1 else "")
    pats = load_ignores(root)
    mode = "full"
    lines = None
    if base:
        try:
            git("rev-parse", "--verify", base + "^{commit}")
            lines = list(added_lines(base))
            mode = "diff"
        except Exception as e:
            print(f"Could not diff against {base} ({e}); scanning every tracked file instead.")
    if lines is None:
        lines = list(all_lines(root))

    findings, scanned_files, taint_cache = [], set(), {}
    for path, ln, text in lines:
        if ignored(path, pats):
            continue
        scanned_files.add(path)
        if path not in taint_cache:
            taint_cache[path] = tainted_names(os.path.join(root, path)) if is_code(path) else {}
        findings += scan_line(path, ln, text, taint_cache[path])
    # whole-file rule: committed .env files
    for path in scanned_files:
        name = os.path.basename(path)
        if re.fullmatch(r"\.env(\.[\w-]+)?", name) and not re.search(r"(example|sample|template|dist|defaults?)$", name):
            findings.append(Finding(path, 1, "dotenv-committed", "risky", "error",
                                    DOTENV_TITLE, DOTENV_FIX))

    findings.sort(key=lambda f: (f.level != "error", f.file, f.line))
    with open(REPORT_PATH, "w") as fh:
        json.dump({"mode": mode, "base": base, "files_scanned": len(scanned_files),
                   "findings": [asdict(f) for f in findings]}, fh, indent=2)

    if len(findings) > MAX_ANNOTATIONS:
        print(f"All {len(findings)} findings (only the first {MAX_ANNOTATIONS} are annotated):")
        for f in findings:
            print(f"  {f.file}:{f.line} [{f.rule}] {f.title}")
    for f in findings[:MAX_ANNOTATIONS]:
        detail = f"{f.title}{' ' + f.preview if f.preview else ''}. Fix: {f.fix} (rule {f.rule}; silence a false positive with a `{INLINE_IGNORE}` comment)"
        print(f"::{f.level} file={f.file},line={f.line},title=Loose Lips: {f.kind}::{esc(detail)}")

    errors = sum(f.level == "error" for f in findings)
    warnings = len(findings) - errors
    print("::sandbox-summary::")
    if not scanned_files:
        print("### Loose Lips: skipped, nothing to scan")
        print("This pull request adds no text lines to check." if mode == "diff" else "No text files found.")
    elif not findings:
        print(f"### Loose Lips: no secrets found in {len(scanned_files)} file(s)")
        print("Checked for credentials of every common type, secrets in logs, and risky key handling.")
    else:
        print(f"### Loose Lips: {errors} problem(s), {warnings} warning(s)")
        print(f"Scope: {'lines added by this pull request' if mode == 'diff' else 'every tracked file'}.\n")
        print("| File | Line | What | How to fix |")
        print("|---|---|---|---|")
        for f in findings[:MAX_ANNOTATIONS]:
            print(f"| `{f.file}` | {f.line} | {f.title} {f.preview} | {f.fix} |")
        print("\nA secret that reached a pushed commit should be rotated even after you delete it.")
    print("::end-sandbox-summary::")
    return 1 if errors else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception as e:  # never let a crash look like "clean"
        print(f"::error title=Loose Lips crashed::{esc(repr(e))}")
        sys.exit(2)
