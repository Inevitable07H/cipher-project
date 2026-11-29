import http.server
import shutil
import socketserver
import threading
from pathlib import Path

import pytest

from cipher.authz import ScopeError, validate_codebase, validate_target_url, confirm_authorisation
from cipher.blackbox.recon import analyse_cookies, analyse_headers, probe_paths
from cipher.config import Settings
from cipher.whitebox.fixer import apply_fixes
from cipher.whitebox.scanner import scan_codebase

DUMMY = Path(__file__).resolve().parents[1] / "dummy_app"


def test_scanner_detects_every_rule_in_dummy_app():
    ids = {f.rule_id for f in scan_codebase(DUMMY)}
    assert ids == {f"CIP-{n:03d}" for n in range(1, 11)}


def test_fixer_changes_only_a_copy(tmp_path):
    work = tmp_path / "app"
    shutil.copytree(DUMMY, work)
    before = (work / "app.py").read_text()
    dest, changes, diff = apply_fixes(work, scan_codebase(work))
    assert (work / "app.py").read_text() == before          # original untouched
    fixed = (dest / "app.py").read_text()
    assert "verify=False" not in fixed and "verify=True" in fixed
    assert "yaml.safe_load(" in fixed and "yaml.load(request" not in fixed
    assert any(rid == "CIP-002" for _, rid, _ in changes)
    assert "verify=True" in diff


def test_fixed_copy_has_fewer_findings(tmp_path):
    work = tmp_path / "app"
    shutil.copytree(DUMMY, work)
    before = len(scan_codebase(work))
    dest, _, _ = apply_fixes(work, scan_codebase(work))
    assert len(scan_codebase(dest)) < before


def test_scope_rejects_non_http_urls():
    with pytest.raises(ScopeError):
        validate_target_url("ftp://example.com")
    with pytest.raises(ScopeError):
        validate_target_url("https://")
    assert validate_target_url("https://example.com") == "https://example.com"


def test_scope_rejects_missing_folder(tmp_path):
    with pytest.raises(ScopeError):
        validate_codebase(tmp_path / "missing")


def test_authorisation_requires_exact_phrase():
    assert confirm_authorisation("x", ask=lambda _: "I AM AUTHORISED")
    assert not confirm_authorisation("x", ask=lambda _: "yes")


def test_header_analysis_flags_missing_and_disclosed():
    ids = {f.rule_id for f in analyse_headers({"server": "nginx/1.18.0"}, is_https=True)}
    assert {"BB-001", "BB-002", "BB-003", "BB-004", "BB-005", "BB-006"} <= ids
    http_ids = {f.rule_id for f in analyse_headers({}, is_https=False)}
    assert "BB-001" not in http_ids


def test_cookie_analysis_flags_each_missing_attribute():
    ids = [f.rule_id for f in analyse_cookies(["sid=abc; Path=/"])]
    assert ids.count("BB-010") == ids.count("BB-011") == ids.count("BB-012") == 1
    assert analyse_cookies(["sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"]) == []


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def test_probe_finds_exposed_file_but_not_catch_all(tmp_path):
    (tmp_path / "index.html").write_text("<html>home</html>")
    (tmp_path / ".env").write_text("SECRET=1234567890\n" * 3)
    handler = lambda *a, **k: _Quiet(*a, directory=str(tmp_path), **k)
    with socketserver.TCPServer(("127.0.0.1", 0), handler) as httpd:
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            settings = Settings(groq_api_key=None, probe_delay=0)
            findings = probe_paths(f"http://127.0.0.1:{port}/", settings,
                                   paths=["/.env", "/admin"], log=lambda *_: None)
        finally:
            httpd.shutdown()
    exposed = [f.location for f in findings]
    assert any(loc.endswith("/.env") for loc in exposed)
    assert not any(loc.endswith("/admin") for loc in exposed)
