from dataclasses import dataclass
from typing import Optional, Tuple

PY = (".py",)
JS = (".js", ".jsx", ".ts", ".tsx", ".html")


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    pattern: str
    extensions: Tuple[str, ...]
    description: str
    remediation: str
    fix: Optional[Tuple[str, str]] = None  # (regex, replacement) applied only when fixing a copy


RULES = [
    Rule("CIP-001", "Hard-coded credential", "High",
         r"(?i)(api[_-]?key|secret|password|passwd|token)\s*=\s*[\"'][^\"'\s]{6,}[\"']",
         PY + JS,
         "A credential is written directly in source code. Anyone who can read the repository can reuse it.",
         "Load the value from an environment variable or secrets manager, then rotate the exposed credential."),
    Rule("CIP-002", "TLS certificate verification disabled", "High",
         r"verify\s*=\s*False", PY,
         "Requests that skip certificate checks are open to man-in-the-middle attacks.",
         "Remove verify=False so default verification applies, or set verify to a trusted CA bundle.",
         fix=(r"verify\s*=\s*False", "verify=True")),
    Rule("CIP-003", "Unsafe YAML loading", "High",
         r"\byaml\.load\((?![^)]*Loader)", PY,
         "yaml.load without a safe loader can build arbitrary Python objects from untrusted input.",
         "Use yaml.safe_load for untrusted input.",
         fix=(r"\byaml\.load\((?![^)]*Loader)", "yaml.safe_load(")),
    Rule("CIP-004", "Dynamic code execution", "High",
         r"\b(eval|exec)\s*\(", PY + JS,
         "eval and exec run strings as code. If any part of the string comes from a user, it becomes code injection.",
         "Replace with explicit parsing or a dispatch table. Never pass request data to eval or exec."),
    Rule("CIP-005", "Shell command execution", "High",
         r"shell\s*=\s*True|\bos\.system\(", PY,
         "Passing strings to a shell lets special characters change the command that runs.",
         "Call subprocess with a list of arguments and no shell, and validate every input."),
    Rule("CIP-006", "SQL built by string formatting", "High",
         r"(?i)execute\(\s*(f[\"']|[\"'].*[\"']\s*(%|\+))", PY,
         "Building SQL with f-strings, % or + lets attacker-controlled text change the query.",
         "Use parameterised queries with placeholders, for example cursor.execute(sql, (value,))."),
    Rule("CIP-007", "Unsafe deserialisation", "Medium",
         r"\bpickle\.loads?\(", PY,
         "Unpickling untrusted data can run arbitrary code.",
         "Use a data-only format such as JSON for data that crosses a trust boundary."),
    Rule("CIP-008", "Weak hash function", "Medium",
         r"hashlib\.(md5|sha1)\(", PY,
         "MD5 and SHA-1 are broken for security use, including password storage.",
         "Use bcrypt, scrypt or argon2 for passwords, and SHA-256 or stronger for integrity checks."),
    Rule("CIP-009", "Debug mode enabled", "Medium",
         r"(?i)\bdebug\s*=\s*True", PY,
         "Debug mode can expose stack traces and interactive consoles.",
         "Read debug from configuration and keep it False in production."),
    Rule("CIP-010", "Unsafe HTML sink", "Medium",
         r"\.innerHTML\s*=", JS,
         "Assigning untrusted text to innerHTML can inject script into the page (DOM XSS).",
         "Use textContent for text, or sanitise HTML with a vetted library before inserting it."),
]
