# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Read the WAF's nginx files the way the WAF's nginx reads them.

The zone check (tasks/waf_zone_pair.yml) stops the play when the operator-owned
WAF files would make nginx refuse its whole config at the next start: a zone
that limit_req or limit_conn applies but nothing declares, a zone declared
twice, or one declared by the other module's directive. Reading the files any
other way than nginx does either refuses a config nginx starts with or passes
one it refuses, so this follows nginx:

- its tokenizer (ngx_conf_read_token in src/core/ngx_conf_file.c). A '#' starts
  a comment only where a word could start. A quote opens a string only there
  too, and the string may hold ';', '#', braces and newlines. A backslash
  escapes the next character anywhere; \\" \\' \\\\ \\t \\r \\n decode, and any
  other escape keeps its backslash. '${' continues a word, and so does a '}'
  or a quote inside one. Text nginx refuses to parse is refused here, in
  nginx's words;
- its block parser: '{' opens a block named by its directive, '}' closes it;
- the limit_req and limit_conn modules. `limit_req_zone KEY zone=NAME:SIZE ...`
  and `limit_conn_zone KEY zone=NAME:SIZE` declare NAME; their parameters come
  in any order after the key, the last zone= names the zone, and nginx takes
  them only at http level, which is outside every block of these files (nginx
  includes all three at http level). `limit_req zone=NAME ...` applies every
  zone it names, and `limit_conn NAME N` applies NAME, at http, server or
  location level. Names keep their case. The rest of a declaration (its size,
  its rate, how many arguments it has) is nginx -t's to check, not this
  reader's.

default.conf.template is a template. With PROXY_SSL=on the image turns the bare
PROXY_SSL_CONFIG line into an include, and this reader makes that same
replacement before it reads the text. It leaves the image's envsubst step
undone, so a '${NAME}' reads as one word where nginx may read several: the
values the role sets there are host names, ports, paths and space-separated
lists (the server aliases, the TLS protocols), which can add words inside the
directive that holds them. A value of that shape holds no ';', brace, quote or
'#', so it moves no directive and no zone name.

Only `carlos_nginx_zones` is exposed as a filter. It returns zone names and
nginx's error text, never the files' contents.
"""

from __future__ import annotations

import re
from typing import Callable, Dict, List, Mapping, Tuple

# A directive: the names of the blocks around it (outermost first), its words.
Directive = Tuple[Tuple[str, ...], List[str]]

_SPACE = " \t\r\n"
# The decoding nginx applies to each word once the tokenizer has cut it.
_DECODED = {'"': '"', "'": "'", "\\": "\\", "t": "\t", "r": "\r", "n": "\n"}
# The image's PROXY_SSL=on step, run over the rendered template.
_PROXY_SSL = re.compile(r"(?m)^([ \t]*)PROXY_SSL_CONFIG[ \t]*$")
# The blocks limit_req and limit_conn may sit in (besides http level itself).
_APPLY_BLOCKS = frozenset({"server", "location"})
_DECLARE = ("limit_req_zone", "limit_conn_zone")
_DIRECTIVES = ("limit_req", "limit_conn") + _DECLARE


def _decode(raw: str) -> str:
    out: List[str] = []
    i = 0
    while i < len(raw):
        if raw[i] == "\\" and raw[i + 1 : i + 2] in _DECODED:
            out.append(_DECODED[raw[i + 1]])
            i += 2
        else:
            out.append(raw[i])
            i += 1
    return "".join(out)


def read_directives(text: str) -> List[Directive]:
    """Every directive in TEXT, in order, its words unquoted and decoded.

    A block's own directive (`server`, `location / `) comes first, then what
    the block holds, each with that block's name. Raises ValueError, worded
    as nginx -t words it, for text nginx refuses to parse.
    """
    text = _PROXY_SSL.sub(r"\1include includes/proxy_backend_ssl.conf;", text)
    found: List[Directive] = []
    blocks: List[str] = []
    words: List[str] = []
    line = 1
    start = 0  # where the word being read starts
    in_word = False  # nginx's !last_space
    quote = ""  # the quote that opened the word being read, if one did
    need_space = False  # a word just closed with a quote
    comment = False
    escaped = False
    variable = False  # the last character was a '$'

    def refused(what: str) -> ValueError:
        return ValueError(f"{what} on line {line}")

    def end_directive(opens_block: bool) -> None:
        nonlocal words, in_word, need_space, quote, variable
        found.append((tuple(blocks), words))
        if opens_block:
            blocks.append(words[0])
        words = []
        in_word = need_space = variable = False
        quote = ""

    for i, ch in enumerate(text):
        if ch == "\n":
            line += 1
            comment = False
        if comment:
            continue
        if escaped:
            escaped = False
            continue
        if need_space:
            if ch in _SPACE:
                in_word = need_space = False
                continue
            if ch in ";{":
                end_directive(ch == "{")
                continue
            if ch != ")":
                raise refused(f'unexpected "{ch}"')
            # A ')' ends the quoted word and starts the next one.
            in_word = need_space = False
        if not in_word:
            start = i
            if ch in _SPACE:
                continue
            if ch in ";{":
                if not words:
                    raise refused(f'unexpected "{ch}"')
                end_directive(ch == "{")
            elif ch == "}":
                if words or not blocks:
                    raise refused('unexpected "}"')
                blocks.pop()
            elif ch == "#":
                comment = True
            else:
                in_word = True
                if ch == "\\":
                    escaped = True
                elif ch in "\"'":
                    start = i + 1
                    quote = ch
                elif ch == "$":
                    variable = True
            continue
        if ch == "{" and variable:
            continue
        variable = False
        if ch == "\\":
            escaped = True
            continue
        if ch == "$":
            variable = True
            continue
        if quote:
            if ch == quote:
                words.append(_decode(text[start:i]))
                quote = ""
                need_space = True
        elif ch in _SPACE or ch in ";{":
            words.append(_decode(text[start:i]))
            in_word = False
            if ch in ";{":
                end_directive(ch == "{")
    if words or in_word:
        raise refused('unexpected end of file, expecting ";" or "}"')
    if blocks:
        raise refused('unexpected end of file, expecting "}"')
    return found


def zone_uses(text: str) -> Dict[str, List[str]]:
    """The zones each limit directive in TEXT names, in file order, repeats kept.

    Keys: limit_req and limit_conn (applied), limit_req_zone and
    limit_conn_zone (declared). Raises ValueError as read_directives does.
    """
    uses: Dict[str, List[str]] = {name: [] for name in _DIRECTIVES}
    for blocks, words in read_directives(text):
        name, args = words[0], words[1:]
        if name in _DECLARE:
            if blocks:
                continue  # nginx refuses it there ("not allowed here")
            # nginx reads each zone=NAME:SIZE in turn and names the zone after
            # the last one. It refuses the whole config over a zone= with no
            # ':' ("invalid zone size"), wherever it stands, and over a last
            # zone= with no name ("must have "zone" parameter"), so such a
            # declaration declares nothing here.
            declared = ""
            for arg in args[1:]:  # args[0] is the key, whatever it looks like
                if arg.startswith("zone="):
                    zone, size_follows, _ = arg[len("zone=") :].partition(":")
                    if not size_follows:
                        declared = ""
                        break
                    declared = zone
            if declared:
                uses[name].append(declared)
        elif name in ("limit_req", "limit_conn") and set(blocks) <= _APPLY_BLOCKS:
            if name == "limit_req":
                uses[name].extend(
                    arg[len("zone=") :]
                    for arg in args
                    if arg.startswith("zone=") and arg != "zone="
                )
            elif args and args[0]:
                uses[name].append(args[0])
    return uses


def zone_uses_by_file(files: Mapping[str, str]) -> Dict[str, List[str]]:
    """zone_uses over FILES (name -> text), merged in their order.

    A file nginx would not parse adds no zones, since what follows its error is
    unknown; "errors" holds "NAME: nginx's message" for it instead.
    """
    merged: Dict[str, List[str]] = {name: [] for name in _DIRECTIVES + ("errors",)}
    for name, text in files.items():
        try:
            uses = zone_uses(text)
        except ValueError as unreadable:
            merged["errors"].append(f"{name}: {unreadable}")
            continue
        for directive, zones in uses.items():
            merged[directive].extend(zones)
    return merged


class FilterModule:
    """The WAF zone check's reader (tasks/waf_zone_pair.yml)."""

    def filters(self) -> Dict[str, Callable[[Mapping[str, str]], Dict[str, List[str]]]]:
        return {"carlos_nginx_zones": zone_uses_by_file}
