<!--
Author: RawNuke
Copyright (c) 2026 RawNuke. All rights reserved.
-->
# cookielint

cookielint checks one `Set-Cookie` header for cookie security rules.
It reports the missing attributes, the invalid values, and the RFC 6265bis
cookie-prefix violations. It uses only the Python standard library.

## How to run

```
python3 -m cookielint [OPTIONS] [HEADER]
```

`HEADER` is one `Set-Cookie` header value. A leading `Set-Cookie:` prefix is
stripped. When `HEADER` is omitted or is `-`, cookielint reads one header
line from standard input. It strips the whitespace at the ends of the line.

### Options

| Option | Meaning |
| --- | --- |
| `--strict` | Treat warnings as errors. Any warning makes the exit code 1. |
| `--format text` | Print one issue per line. This is the default. |
| `--format json` | Print one deterministic JSON object. |
| `-h`, `--help` | Print usage, the rule codes, and the exit-code meanings. Exit 0. |

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No errors. Warnings are allowed without `--strict`. |
| 1 | At least one error. With `--strict`, at least one warning. |
| 2 | Usage or input error. The input is empty, or the first component has no `name=value` pair. |

## The rules

cookielint splits the header on `;`. The first part must be a `name=value`
pair. The remaining parts are attributes. An attribute is a flag such as
`Secure`, or a `name=value` pair such as `SameSite=Lax`. Attribute names are
matched without case. Spaces around each part are trimmed.

The known attributes are `Secure`, `HttpOnly`, `SameSite`, `Domain`, `Path`,
`Max-Age`, `Expires`, and `Partitioned`. Any other attribute name gives the
`unknown-attribute` warning.

| Code | Severity | Meaning |
| --- | --- | --- |
| `empty-name` | error | The cookie name is empty. |
| `missing-secure` | warning | No `Secure` attribute is present. |
| `missing-httponly` | warning | No `HttpOnly` attribute is present. |
| `missing-samesite` | warning | No `SameSite` attribute is present. |
| `invalid-samesite` | error | `SameSite` is not `Strict`, `Lax`, or `None`, case-insensitive. |
| `samesite-none-without-secure` | error | `SameSite=None` has no `Secure` attribute. |
| `invalid-max-age` | error | `Max-Age` is not a base-10 integer. A leading `-` is allowed. |
| `both-expires-and-max-age` | warning | Both `Expires` and `Max-Age` are present. |
| `leading-dot-domain` | warning | `Domain` begins with a dot. |
| `duplicate-attribute` | warning | One attribute name appears more than once. |
| `unknown-attribute` | warning | An attribute name is outside the known set. |
| `secure-prefix-violation` | error | The name starts with `__Secure-` and has no `Secure` attribute. |
| `host-prefix-violation` | error | The name starts with `__Host-` and has no `Secure`, or has a `Domain`, or has a `Path` that is not exactly `/`. |

## The output

The text format prints one issue per line as `severity: code: message`,
sorted by code. When there are no errors, it prints `OK: cookie looks good`.
Under `--strict`, it prints the OK line only when there are no warnings either.

The JSON format prints one object with two keys, in this order:

1. `summary` with `name`, `secure`, `http_only`, `same_site`, `error_count`,
   and `warning_count`. `secure` and `http_only` are booleans. `same_site` is
   the `SameSite` value or `null`.
2. `issues`, a list of `severity`, `code`, and `message` objects sorted by
   `code`.

## Example

```
$ python3 -m cookielint "session=xyz; SameSite=None; HttpOnly; Max-Age=3600"
warning: missing-secure: the Secure attribute is absent
error: samesite-none-without-secure: SameSite=None requires the Secure attribute
$ echo "Set-Cookie: id=abc; Secure; HttpOnly; SameSite=Lax" | \
    python3 -m cookielint --format json -
{"summary": {"name": "id", "secure": true, "http_only": true, "same_site": "Lax", "error_count": 0, "warning_count": 0}, "issues": []}
```

## Limits

- cookielint lints one header per run. It does not read a full HTTP response.
- It checks attributes and the prefix rules. It does not validate the exact
  `Expires` date format.
- It does not judge the cookie value content or size.
- It reports only. It never rewrites the header or sets a cookie.
- Results go to stdout. Errors go to stderr. No files are written.

## Development

```
python3 -m pytest
```

The test suite runs the real command as a subprocess. It covers every
acceptance case, including the JSON structure and the exit codes.

## License

MIT. Copyright (c) 2026 RawNuke. All rights reserved.
