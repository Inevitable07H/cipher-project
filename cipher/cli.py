from pathlib import Path

from cipher import __version__
from cipher.ai.groq_client import review_findings
from cipher.authz import ScopeError, confirm_authorisation, validate_codebase, validate_target_url
from cipher.blackbox.recon import run_blackbox
from cipher.config import get_settings
from cipher.models import SEVERITY_ORDER
from cipher.report import build_markdown, save_reports
from cipher.whitebox.fixer import apply_fixes
from cipher.whitebox.scanner import scan_codebase

BANNER = f"""
  ____ ___ ____  _   _ _____ ____
 / ___|_ _|  _ \\| | | | ____|  _ \\
| |    | || |_) | |_| |  _| | |_) |
| |___ | ||  __/|  _  | |___|  _ <
 \\____|___|_|   |_| |_|_____|_| \\_\\   v{__version__}
 Terminal security assessment: white-box and black-box
"""


def stage(n, total, name):
    print(f"\n[{n}/{total}] {name}")


def print_summary(findings):
    ordered = sorted(findings, key=lambda f: -SEVERITY_ORDER.get(f.severity, 0))
    for f in ordered:
        print(f"  [{f.severity:<6}] {f.rule_id} {f.title} @ {f.location}")
    if not findings:
        print("  No findings.")


def whitebox(settings, ask=input, outdir="cipher_reports"):
    try:
        root = validate_codebase(ask("Path to the codebase folder: "))
    except ScopeError as exc:
        print(f"Scope check failed: {exc}")
        return
    if not confirm_authorisation(str(root), ask):
        print("Authorisation not confirmed. Stopping.")
        return
    stage(1, 5, "Scoping: codebase accepted and authorised")
    stage(2, 5, "Analysis: scanning source files with rules")
    findings = scan_codebase(root)
    print_summary(findings)
    stage(3, 5, "AI triage: explaining findings with Groq")
    ai_text = review_findings(settings, findings)
    print(ai_text)
    stage(4, 5, "Reporting")
    notes = ["Scoping: folder validated and authorisation confirmed",
             f"Analysis: {len(findings)} rule matches across source files",
             "AI triage: performed" if settings.groq_api_key else "AI triage: skipped (no key)"]
    md = build_markdown("White-box", str(root), "White-box (codebase)", findings, notes, ai_text)
    md_path, json_path = save_reports(outdir, "whitebox", md, findings)
    print(f"Report: {md_path}\nData:   {json_path}")
    fixable = [f for f in findings if f.fixable]
    if not fixable:
        return
    answer = ask(f"\n{len(fixable)} finding(s) have safe automatic fixes. Apply them to a COPY? [y/N]: ")
    if answer.strip().lower() != "y":
        return
    stage(5, 5, "Remediation: applying fixes to a copy and re-scanning")
    dest, changes, diff = apply_fixes(root, findings)
    for rel, rid, count in changes:
        print(f"  {rid}: {count} change(s) in {rel}")
    print(diff or "  No text changes were needed.")
    remaining = scan_codebase(dest)
    print(f"Fixed copy: {dest}\nFindings before: {len(findings)}  after: {len(remaining)}")


def blackbox(settings, ask=input, outdir="cipher_reports"):
    try:
        url = validate_target_url(ask("Target URL (http or https): "))
    except ScopeError as exc:
        print(f"Scope check failed: {exc}")
        return
    if not confirm_authorisation(url, ask):
        print("Authorisation not confirmed. Stopping.")
        return
    stage(1, 5, "Scoping: target accepted and authorised")
    stage(2, 5, "Reconnaissance: fetching response, headers and cookies")
    findings, meta = run_blackbox(url, settings)
    stage(3, 5, "Exposure checks: GET probes with baseline comparison")
    print_summary(findings)
    stage(4, 5, "AI triage and reporting")
    ai_text = review_findings(settings, findings)
    print(ai_text)
    notes = ["Scoping: URL validated and authorisation confirmed",
             f"Reconnaissance: final URL {meta['final_url']}, status {meta['status']}, server {meta['server']}",
             "Exposure checks: GET requests only, rate limited, baseline comparison",
             "AI triage: performed" if settings.groq_api_key else "AI triage: skipped (no key)"]
    md = build_markdown("Black-box", url, "Black-box (URL)", findings, notes, ai_text)
    md_path, json_path = save_reports(outdir, "blackbox", md, findings)
    print(f"Report: {md_path}\nData:   {json_path}")
    stage(5, 5, "Done")


MENU = "\nChoose a mode:\n  1) White-box: codebase folder\n  2) Black-box: target URL\n  q) Quit\n> "


def main(argv=None, ask=input):
    settings = get_settings()
    print(BANNER)
    while True:
        choice = ask(MENU).strip().lower()
        if choice == "1":
            whitebox(settings, ask)
        elif choice == "2":
            blackbox(settings, ask)
        elif choice in ("q", "quit", "exit"):
            return 0
        else:
            print("Please enter 1, 2 or q.")
