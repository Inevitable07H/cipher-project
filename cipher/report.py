import json
from datetime import datetime
from pathlib import Path

from cipher.models import SEVERITY_ORDER


def _counts(findings):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def build_markdown(title, target, mode, findings, stage_notes, ai_text, extra_lines=None) -> str:
    ordered = sorted(findings, key=lambda f: -SEVERITY_ORDER.get(f.severity, 0))
    lines = [f"# Cipher Assessment Report: {title}", "",
             f"- Mode: {mode}", f"- Target: {target}",
             f"- Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ""]
    if extra_lines:
        lines += extra_lines + [""]
    lines += ["## Summary", "", "| Severity | Count |", "|---|---|"]
    for sev, n in _counts(findings).items():
        lines.append(f"| {sev} | {n} |")
    lines += ["", "## Stages", ""] + [f"- {note}" for note in stage_notes] + [""]
    lines += ["## Findings", ""]
    if not ordered:
        lines.append("No findings were raised by the implemented checks.")
    for i, f in enumerate(ordered, 1):
        lines += [f"### {i}. [{f.severity}] {f.title} ({f.rule_id})", "",
                  f"- Location: {f.location}", f"- Evidence: `{f.evidence}`",
                  f"- Risk: {f.description}", f"- Remediation: {f.remediation}",
                  f"- Automatic fix available: {'yes' if f.fixable else 'no'}", ""]
    lines += ["## AI Review", "", ai_text, ""]
    lines += ["## Limitations", "",
              "Rule-based checks produce false positives and miss logic flaws. Black-box checks are "
              "non-intrusive and do not attempt exploitation. Results need expert validation."]
    return "\n".join(lines) + "\n"


def save_reports(outdir, name, markdown, findings):
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    md_path = outdir / f"{name}-{stamp}.md"
    json_path = outdir / f"{name}-{stamp}.json"
    md_path.write_text(markdown, encoding="utf-8")
    json_path.write_text(json.dumps([f.to_dict() for f in findings], indent=2), encoding="utf-8")
    return md_path, json_path
