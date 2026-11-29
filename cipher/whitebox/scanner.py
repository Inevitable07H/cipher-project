import re
from pathlib import Path

from cipher.models import Finding
from cipher.whitebox.rules import RULES

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}
MAX_BYTES = 1_000_000


def iter_files(root: Path):
    for path in root.rglob("*"):
        rel_parts = path.relative_to(root).parts[:-1]
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if path.is_file() and path.stat().st_size <= MAX_BYTES:
            yield path


def scan_codebase(root) -> list:
    root = Path(root)
    compiled = [(rule, re.compile(rule.pattern)) for rule in RULES]
    findings = []
    for path in iter_files(root):
        applicable = [(r, c) for r, c in compiled if path.suffix in r.extensions]
        if not applicable:
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        for number, line in enumerate(lines, start=1):
            for rule, regex in applicable:
                if regex.search(line):
                    findings.append(Finding(
                        rule_id=rule.rule_id, title=rule.title, severity=rule.severity,
                        location=f"{rel}:{number}", evidence=line.strip()[:200],
                        description=rule.description, remediation=rule.remediation,
                        fixable=rule.fix is not None,
                    ))
    return findings
