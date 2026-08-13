# Author: RawNuke
# Copyright (c) 2026 RawNuke. All rights reserved.

"""The command-line interface for cookielint."""

import argparse
import json
import sys

from .lint import InputError, lint_header, parse_header

RULE_DOC = """\
Rule codes and severities:
  error   empty-name                the cookie name is empty
  warning missing-secure            the Secure attribute is absent
  warning missing-httponly          the HttpOnly attribute is absent
  warning missing-samesite          the SameSite attribute is absent
  error   invalid-samesite          SameSite is not Strict, Lax, or None
  error   samesite-none-without-secure  SameSite=None without Secure
  error   invalid-max-age           Max-Age is not a base-10 integer
  warning both-expires-and-max-age  Expires and Max-Age are both present
  warning leading-dot-domain        Domain begins with a dot
  warning duplicate-attribute       one attribute name appears more than once
  warning unknown-attribute         an attribute name outside the known set
  error   secure-prefix-violation   a __Secure- name without Secure
  error   host-prefix-violation     a __Host- name with Secure, Domain, or
                                    a Path that is not exactly /

Exit codes:
  exit code 0  no errors (warnings are allowed without --strict)
  exit code 1  at least one error, or a warning under --strict
  exit code 2  usage or input error
"""


def build_parser():
    """Build and return the argument parser."""
    parser = argparse.ArgumentParser(
        prog="cookielint",
        description=(
            "Lint one Set-Cookie header for the Secure, HttpOnly, SameSite, "
            "and cookie-prefix security rules."
        ),
        epilog=RULE_DOC,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="treat warnings as errors, so any warning gives exit code 1",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "header",
        nargs="?",
        default="-",
        help=(
            "one Set-Cookie header value; a leading 'Set-Cookie:' prefix is "
            "stripped; omit or use '-' to read one line from standard input"
        ),
    )
    return parser


def read_header(args, header_arg):
    """Return the header string from the argument or standard input."""
    if header_arg in (None, "-"):
        return sys.stdin.readline().strip()
    return header_arg


def main(argv=None):
    """Run the CLI and return the exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    header = read_header(args, args.header)
    if not header:
        parser.error("empty input: no Set-Cookie header was given")

    try:
        name, _value, attributes = parse_header(header)
    except InputError as exc:
        print(f"cookielint: error: {exc}", file=sys.stderr)
        return 2

    issues = lint_header(name, attributes)

    same_site = None
    for attr_name, attr_value in attributes:
        if attr_name.lower() == "samesite":
            same_site = attr_value

    if args.format == "json":
        output = {
            "summary": {
                "name": name,
                "secure": not any(
                    issue["code"] == "missing-secure" for issue in issues
                ),
                "http_only": not any(
                    issue["code"] == "missing-httponly" for issue in issues
                ),
                "same_site": same_site,
                "error_count": sum(
                    1 for issue in issues if issue["severity"] == "error"
                ),
                "warning_count": sum(
                    1 for issue in issues if issue["severity"] == "warning"
                ),
            },
            "issues": issues,
        }
        print(json.dumps(output))
    else:
        for issue in issues:
            print(f"{issue['severity']}: {issue['code']}: {issue['message']}")
        if not issues or (
            not any(issue["severity"] == "error" for issue in issues)
            and not args.strict
        ):
            print("OK: cookie looks good")

    error_count = sum(1 for issue in issues if issue["severity"] == "error")
    warning_count = sum(1 for issue in issues if issue["severity"] == "warning")
    if error_count > 0:
        return 1
    if args.strict and warning_count > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
