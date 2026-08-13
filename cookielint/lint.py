# Author: RawNuke
# Copyright (c) 2026 RawNuke. All rights reserved.

"""The lint rules for one Set-Cookie header."""

KNOWN_ATTRIBUTES = (
    "secure",
    "httponly",
    "samesite",
    "domain",
    "path",
    "max-age",
    "expires",
    "partitioned",
)

VALID_SAMESITE_VALUES = ("strict", "lax", "none")


class InputError(Exception):
    """Raised when the input is not a cookie header at all."""


def _first_equals_position(part):
    """Return the index of the first '=' in part, or -1 when absent."""
    return part.find("=")


def parse_header(header):
    """Split a Set-Cookie header value into (name, value, attributes).

    Attributes is a list of (name, value_or_None) pairs in input order.
    The attribute name keeps the case the input used. A flag such as
    Secure has a None value.
    """
    header = header.strip()
    if header[:11].lower() == "set-cookie:":
        header = header[11:].strip()
    parts = header.split(";")
    first = parts[0].strip()
    eq = _first_equals_position(first)
    if eq < 0:
        raise InputError("the first component is not a name=value pair")
    name = first[:eq].strip()
    value = first[eq + 1 :].strip()
    attributes = []
    for part in parts[1:]:
        part = part.strip()
        if not part:
            continue
        attr_eq = _first_equals_position(part)
        if attr_eq < 0:
            attributes.append((part, None))
        else:
            attributes.append((part[:attr_eq].strip(), part[attr_eq + 1 :].strip()))
    return name, value, attributes


def _issue(severity, code, message):
    return {"severity": severity, "code": code, "message": message}


def lint_header(name, attributes):
    """Return the list of issues for a parsed cookie header.

    Issues are sorted by code for a deterministic order.
    """
    issues = []
    attr_present = {known: False for known in KNOWN_ATTRIBUTES}
    samesite_value = None
    domain_value = None
    max_age_value = None
    path_value = None
    has_secure = False
    counts = {}

    for attr_name, attr_value in attributes:
        key = attr_name.lower()
        counts[key] = counts.get(key, 0) + 1
        if key not in KNOWN_ATTRIBUTES:
            issues.append(
                _issue(
                    "warning",
                    "unknown-attribute",
                    f"unknown attribute {attr_name}",
                )
            )
            continue
        attr_present[key] = True
        if key == "secure":
            has_secure = True
        if key == "samesite":
            samesite_value = attr_value
        if key == "domain":
            domain_value = attr_value
        if key == "max-age":
            max_age_value = attr_value
        if key == "path":
            path_value = attr_value

    for key in KNOWN_ATTRIBUTES:
        if counts.get(key, 0) > 1:
            issues.append(
                _issue(
                    "warning",
                    "duplicate-attribute",
                    f"attribute {key} appears more than once",
                )
            )

    if not name:
        issues.append(_issue("error", "empty-name", "the cookie name is empty"))
    if not attr_present["secure"]:
        issues.append(
            _issue("warning", "missing-secure", "the Secure attribute is absent")
        )
    if not attr_present["httponly"]:
        issues.append(
            _issue("warning", "missing-httponly", "the HttpOnly attribute is absent")
        )
    if not attr_present["samesite"]:
        issues.append(
            _issue("warning", "missing-samesite", "the SameSite attribute is absent")
        )
    if samesite_value is not None and samesite_value.lower() not in (
        VALID_SAMESITE_VALUES
    ):
        issues.append(
            _issue(
                "error",
                "invalid-samesite",
                f"SameSite value {samesite_value} is not Strict, Lax, or None",
            )
        )
    if samesite_value is not None and samesite_value.lower() == "none" and not has_secure:
        issues.append(
            _issue(
                "error",
                "samesite-none-without-secure",
                "SameSite=None requires the Secure attribute",
            )
        )
    if attr_present["max-age"] and (
        max_age_value is None or not _is_valid_max_age(max_age_value)
    ):
        issues.append(
            _issue(
                "error",
                "invalid-max-age",
                f"Max-Age value {max_age_value} is not a base-10 integer",
            )
        )
    if attr_present["expires"] and attr_present["max-age"]:
        issues.append(
            _issue(
                "warning",
                "both-expires-and-max-age",
                "the Expires and Max-Age attributes are both present",
            )
        )
    if attr_present["domain"] and domain_value is not None and domain_value.startswith(
        "."
    ):
        issues.append(
            _issue(
                "warning",
                "leading-dot-domain",
                "the Domain attribute begins with a dot",
            )
        )
    if name.startswith("__Secure-") and not has_secure:
        issues.append(
            _issue(
                "error",
                "secure-prefix-violation",
                "a __Secure- name requires the Secure attribute",
            )
        )
    if name.startswith("__Host-"):
        host_problems = []
        if not has_secure:
            host_problems.append("it has no Secure attribute")
        if domain_value is not None:
            host_problems.append("it has a Domain attribute")
        if path_value != "/":
            host_problems.append("its Path is not exactly /")
        if host_problems:
            issues.append(
                _issue(
                    "error",
                    "host-prefix-violation",
                    "a __Host- name requires Secure, no Domain, and Path=/ ("
                    + "; ".join(host_problems)
                    + ")",
                )
            )

    issues.sort(key=lambda issue: issue["code"])
    return issues


def _is_valid_max_age(value):
    """Return True when value is a base-10 integer, '-' allowed at the start."""
    value = value.removeprefix("-")
    return value.isdigit()
