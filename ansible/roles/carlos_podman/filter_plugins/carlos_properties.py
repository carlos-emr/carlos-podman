# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Read an installed carlos.properties the way CARLOS reads it.

The upgrade advisory (tasks/properties_posture.yml) must not miss a line
CARLOS honours, nor flag one it ignores. CARLOS loads the file with
java.util.Properties.load, so this follows that syntax: `=`, `:` or plain
whitespace separates key and value; `#` and `!` start a comment line; a line
ending in an odd number of backslashes continues on the next; `\\uXXXX` and
the other escapes are decoded; the last duplicate wins. It then applies
CARLOS's own reading of the three keys the advisory checks.

Only `carlos_properties_posture` is exposed as a filter, and it returns
booleans: the file holds the database password, so nothing that hands back
file text may reach a template, a debug message or a failure.
"""

from __future__ import annotations

from typing import Callable, Dict, Iterator, List

_WHITESPACE = " \t\f"
_ESCAPES = {"t": "\t", "n": "\n", "r": "\r", "f": "\f"}

# What CARLOS uses when the file has no such key: the WAR's own
# src/main/resources/carlos.properties (enforcing limiter, no local prefix).
_WAR_DEFAULTS = {
    "WAF_RATE_LIMIT_ENABLED": "true",
    "WAF_RATE_LIMIT_MODE": "enforce",
    "login_local_ip": "",
}


def _logical_lines(text: str) -> Iterator[str]:
    """Properties.LineReader: comments and blank lines dropped, continuations joined."""
    natural = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    i = 0
    while i < len(natural):
        line = natural[i].lstrip(_WHITESPACE)
        i += 1
        if not line or line[0] in "#!":
            continue  # a comment is never continued
        parts: List[str] = []
        while True:
            trailing = len(line) - len(line.rstrip("\\"))
            if trailing % 2 == 0:
                parts.append(line)
                break
            parts.append(line[:-1])
            if i >= len(natural):
                break  # a backslash at end of input continues onto nothing
            line = natural[i].lstrip(_WHITESPACE)
            i += 1
        yield "".join(parts)


def _unescape(raw: str) -> str:
    """Properties.loadConvert: \\uXXXX, \\t \\n \\r \\f, and any other \\c as c."""
    out: List[str] = []
    i = 0
    while i < len(raw):
        c = raw[i]
        i += 1
        if c != "\\" or i >= len(raw):
            out.append(c)
            continue
        c = raw[i]
        i += 1
        if c == "u":
            digits = raw[i : i + 4]
            try:
                out.append(chr(int(digits, 16)) if len(digits) == 4 else "")
            except ValueError:
                out.append("")  # Java refuses the whole file; read leniently here
            i += 4
        else:
            out.append(_ESCAPES.get(c, c))
    return "".join(out)


def load_properties(text: str) -> Dict[str, str]:
    """Properties.load over `text`: key -> value, the last duplicate winning."""
    props: Dict[str, str] = {}
    for line in _logical_lines(text):
        key_end = len(line)
        value_start = len(line)
        has_separator = False
        escaped = False
        for pos, c in enumerate(line):
            if not escaped and c in "=:":
                key_end, value_start, has_separator = pos, pos + 1, True
                break
            if not escaped and c in _WHITESPACE:
                key_end, value_start = pos, pos + 1
                break
            escaped = (c == "\\") and not escaped
        while value_start < len(line):
            c = line[value_start]
            if c in _WHITESPACE:
                value_start += 1
            elif not has_separator and c in "=:":
                has_separator = True
                value_start += 1
            else:
                break
        props[_unescape(line[:key_end])] = _unescape(line[value_start:])
    return props


def _java_trim(value: str) -> str:
    """String.trim: strips every character at or below U+0020 from both ends."""
    start, end = 0, len(value)
    while start < end and value[start] <= " ":
        start += 1
    while end > start and value[end - 1] <= " ":
        end -= 1
    return value[start:end]


def rate_limit_posture(text: str) -> Dict[str, bool]:
    """How CARLOS reads the limiter and local-IP keys of this override file.

    - rate_limit_enabled: CarlosProperties.isPropertyActive — only true, yes
      or on, trimmed and in any case, turn RateLimitFilter on;
    - rate_limit_enforcing: RateLimitFilter — `enforce` in any case answers
      429; blank, `detect` or any other value only logs;
    - login_local_ip_set: LoginCheckLogin.ipFound — at least one non-blank
      comma-separated prefix.
    """
    props = dict(_WAR_DEFAULTS)
    props.update(load_properties(text))
    enabled = _java_trim(props["WAF_RATE_LIMIT_ENABLED"]).lower() in ("true", "yes", "on")
    enforcing = _java_trim(props["WAF_RATE_LIMIT_MODE"]).lower() == "enforce"
    local_ip = any(_java_trim(p) for p in props["login_local_ip"].split(","))
    return {
        "rate_limit_enabled": enabled,
        "rate_limit_enforcing": enforcing,
        "login_local_ip_set": local_ip,
    }


class FilterModule:
    """Ansible entry point."""

    def filters(self) -> Dict[str, Callable[[str], Dict[str, bool]]]:
        return {"carlos_properties_posture": rate_limit_posture}
