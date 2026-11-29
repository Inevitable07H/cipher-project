import difflib
import re
import shutil
from pathlib import Path

from cipher.whitebox.rules import RULES

IGNORE = shutil.ignore_patterns(".git", "node_modules", "venv", ".venv", "__pycache__")


def apply_fixes(root, findings):
    """Copy the codebase to <name>_cipher_fixed and apply only safe, rule-defined fixes there.
    The original folder is never modified."""
    root = Path(root)
    dest = root.parent / f"{root.name}_cipher_fixed"
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(root, dest, ignore=IGNORE)

    rule_map = {r.rule_id: r for r in RULES if r.fix is not None}
    by_file = {}
    for finding in findings:
        if finding.fixable:
            rel = finding.location.rsplit(":", 1)[0]
            by_file.setdefault(rel, set()).add(finding.rule_id)

    changes, diffs = [], []
    for rel, rule_ids in sorted(by_file.items()):
        path = dest / rel
        original = path.read_text(encoding="utf-8", errors="ignore")
        updated = original
        for rid in sorted(rule_ids):
            pattern, replacement = rule_map[rid].fix
            updated, count = re.subn(pattern, replacement, updated)
            if count:
                changes.append((rel, rid, count))
        if updated != original:
            path.write_text(updated, encoding="utf-8")
            diffs.append("".join(difflib.unified_diff(
                original.splitlines(True), updated.splitlines(True),
                fromfile=f"a/{rel}", tofile=f"b/{rel}")))
    return dest, changes, "".join(diffs)
