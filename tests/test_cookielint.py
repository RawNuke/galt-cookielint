# Author: RawNuke
# Copyright (c) 2026 RawNuke. All rights reserved.

"""Acceptance tests for the cookielint CLI.

Every test runs the real command 'python3 -m cookielint' as a subprocess.
"""

import json
import subprocess
import sys
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent.parent


def run_cli(args, stdin_text=None):
    """Run the real CLI and return (returncode, stdout, stderr)."""
    proc = subprocess.run(
        [sys.executable, "-m", "cookielint", *args],
        cwd=str(WORKSPACE),
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def codes_of(stdout):
    """Return the sorted list of issue codes from the JSON output."""
    return [issue["code"] for issue in json.loads(stdout)["issues"]]


def first_issue(stdout, code):
    """Return the issue with the given code from the JSON output."""
    issues = json.loads(stdout)["issues"]
    return next(issue for issue in issues if issue["code"] == code)


def test_good_cookie_reports_nothing_and_exits_zero():
    rc, out, _err = run_cli(["id=abc; Secure; HttpOnly; SameSite=Lax"])
    assert rc == 0
    assert out.strip() == "OK: cookie looks good"


def test_good_cookie_json_exact_issues():
    rc, out, _err = run_cli(
        ["--format", "json", "id=abc; Secure; HttpOnly; SameSite=Lax"]
    )
    assert rc == 0
    assert json.loads(out)["issues"] == []
    summary = json.loads(out)["summary"]
    assert summary["name"] == "id"
    assert summary["secure"] is True
    assert summary["http_only"] is True
    assert summary["same_site"] == "Lax"
    assert summary["error_count"] == 0
    assert summary["warning_count"] == 0


def test_missing_protections_warnings_and_strict():
    rc, out, _err = run_cli(["--format", "json", "id=abc"])
    assert rc == 0
    assert codes_of(out) == [
        "missing-httponly",
        "missing-samesite",
        "missing-secure",
    ]
    issues = json.loads(out)["issues"]
    assert all(issue["severity"] == "warning" for issue in issues)
    rc_strict, _out_strict, _err_strict = run_cli(["--strict", "id=abc"])
    assert rc_strict == 1


def test_samesite_none_without_secure_is_error():
    rc, out, _err = run_cli(["--format", "json", "id=abc; SameSite=None; HttpOnly"])
    assert rc == 1
    assert "samesite-none-without-secure" in codes_of(out)
    assert first_issue(out, "samesite-none-without-secure")["severity"] == "error"


def test_samesite_none_with_secure_is_clean():
    rc, out, _err = run_cli(
        ["--format", "json", "id=abc; SameSite=None; Secure; HttpOnly"]
    )
    assert "samesite-none-without-secure" not in codes_of(out)
    assert rc == 0


def test_invalid_samesite_is_error():
    rc, out, _err = run_cli(
        ["--format", "json", "id=abc; Secure; HttpOnly; SameSite=Bogus"]
    )
    assert rc == 1
    assert "invalid-samesite" in codes_of(out)
    assert first_issue(out, "invalid-samesite")["severity"] == "error"


def test_invalid_max_age_is_error_and_valid_values_accepted():
    rc, out, _err = run_cli(
        ["--format", "json", "id=abc; Secure; HttpOnly; SameSite=Lax; Max-Age=abc"]
    )
    assert rc == 1
    assert "invalid-max-age" in codes_of(out)
    for good in ("Max-Age=3600", "Max-Age=-1"):
        rc_ok, out_ok, _err_ok = run_cli(
            ["--format", "json", f"id=abc; Secure; HttpOnly; SameSite=Lax; {good}"]
        )
        assert rc_ok == 0
        assert "invalid-max-age" not in codes_of(out_ok)


def test_host_prefix_good():
    rc, out, _err = run_cli(["--format", "json", "__Host-id=abc; Secure; Path=/"])
    assert rc == 0
    assert "host-prefix-violation" not in codes_of(out)


def test_host_prefix_with_domain_is_error():
    rc, out, _err = run_cli(
        ["--format", "json", "__Host-id=abc; Secure; Path=/; Domain=example.com"]
    )
    assert rc == 1
    assert "host-prefix-violation" in codes_of(out)
    assert first_issue(out, "host-prefix-violation")["severity"] == "error"


def test_host_prefix_without_secure_is_error():
    rc, out, _err = run_cli(["--format", "json", "__Host-id=abc; Path=/"])
    assert rc == 1
    assert "host-prefix-violation" in codes_of(out)


def test_secure_prefix_good():
    rc, out, _err = run_cli(["--format", "json", "__Secure-id=abc; Secure"])
    assert rc == 0
    assert "secure-prefix-violation" not in codes_of(out)


def test_secure_prefix_without_secure_is_error():
    rc, out, _err = run_cli(["--format", "json", "__Secure-id=abc; HttpOnly"])
    assert rc == 1
    assert "secure-prefix-violation" in codes_of(out)
    assert first_issue(out, "secure-prefix-violation")["severity"] == "error"


def test_both_expires_and_max_age_is_warning():
    header = (
        "id=abc; Secure; HttpOnly; SameSite=Lax; Max-Age=10; "
        "Expires=Wed, 21 Oct 2026 07:28:00 GMT"
    )
    rc, out, _err = run_cli(["--format", "json", header])
    assert rc == 0
    assert "both-expires-and-max-age" in codes_of(out)
    assert first_issue(out, "both-expires-and-max-age")["severity"] == "warning"


def test_leading_dot_domain_is_warning():
    rc, out, _err = run_cli(
        ["--format", "json", "id=abc; Secure; HttpOnly; SameSite=Lax; Domain=.example.com"]
    )
    assert rc == 0
    assert "leading-dot-domain" in codes_of(out)
    assert first_issue(out, "leading-dot-domain")["severity"] == "warning"


def test_duplicate_attribute_is_warning():
    rc, out, _err = run_cli(
        ["--format", "json", "id=abc; Secure; Secure; HttpOnly; SameSite=Lax"]
    )
    assert rc == 0
    assert "duplicate-attribute" in codes_of(out)
    assert first_issue(out, "duplicate-attribute")["severity"] == "warning"


def test_unknown_attribute_is_warning():
    rc, out, _err = run_cli(
        ["--format", "json", "id=abc; Secure; HttpOnly; SameSite=Lax; Frobnicate"]
    )
    assert rc == 0
    assert "unknown-attribute" in codes_of(out)
    assert first_issue(out, "unknown-attribute")["severity"] == "warning"


def test_set_cookie_prefix_stripped_and_stdin_json():
    stdin_text = "Set-Cookie: id=abc; Secure; HttpOnly; SameSite=Lax"
    rc, out, _err = run_cli(["--format", "json", "-"], stdin_text=stdin_text)
    assert rc == 0
    parsed = json.loads(out)
    assert parsed["issues"] == []
    assert parsed["summary"]["name"] == "id"


def test_not_a_cookie_exits_two_with_message():
    rc, _out, err = run_cli(["justaflag"])
    assert rc == 2
    assert "name=value" in err


def test_help_lists_rules_and_exit_codes_and_exits_zero():
    rc, out, _err = run_cli(["--help"])
    assert rc == 0
    for code in (
        "empty-name",
        "missing-secure",
        "missing-httponly",
        "missing-samesite",
        "invalid-samesite",
        "samesite-none-without-secure",
        "invalid-max-age",
        "both-expires-and-max-age",
        "leading-dot-domain",
        "duplicate-attribute",
        "unknown-attribute",
        "secure-prefix-violation",
        "host-prefix-violation",
    ):
        assert code in out
    assert "exit code 0" in out
    assert "exit code 1" in out
    assert "exit code 2" in out


def test_json_is_deterministic_and_sorted_by_code():
    header = "id=abc; SameSite=None; HttpOnly; Max-Age=abc; Secure"
    _rc1, out1, _err1 = run_cli(["--format", "json", header])
    _rc2, out2, _err2 = run_cli(["--format", "json", header])
    assert out1 == out2
    parsed = json.loads(out1)
    codes = [issue["code"] for issue in parsed["issues"]]
    assert codes == sorted(codes)
    assert list(parsed.keys()) == ["summary", "issues"]
    assert list(parsed["summary"].keys()) == [
        "name",
        "secure",
        "http_only",
        "same_site",
        "error_count",
        "warning_count",
    ]


def test_empty_input_exits_two():
    rc, _out, _err = run_cli([""])
    assert rc == 2
    rc_stdin, _out_stdin, _err_stdin = run_cli(["-"], stdin_text="   ")
    assert rc_stdin == 2
