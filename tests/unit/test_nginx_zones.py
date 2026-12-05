# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""The WAF zone check's reader for the operator-owned nginx files.

The role's filter plugin (ansible/roles/carlos_podman/filter_plugins/
carlos_nginx_zones.py) must read default.conf.template, nginx-limits.conf and
nginx-headers.conf the way the WAF's nginx does: its tokenizer
(ngx_conf_read_token), its block parser, and the limit_req and limit_conn
modules' reading of their arguments. A reader that differs either refuses a
config nginx starts with, or passes one nginx refuses at the next WAF start,
which takes the HTTPS front door down. Each case below was checked against
nginx 1.24 when it was written: nginx -t for what nginx accepts and refuses
(and its error text), and a live server for the decoded words.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType
from typing import Dict, List, Sequence, Tuple

import pytest

ROOT = Path(__file__).resolve().parents[2]
PLUGIN = ROOT / "ansible" / "roles" / "carlos_podman" / "filter_plugins" / "carlos_nginx_zones.py"
WAF = ROOT / "conf" / "waf"
WAF_FILES = ("default.conf.template", "nginx-limits.conf", "nginx-headers.conf")


def _load_plugin() -> ModuleType:
    spec = importlib.util.spec_from_file_location("carlos_nginx_zones_plugin", PLUGIN)
    assert spec and spec.loader, PLUGIN
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def plugin() -> ModuleType:
    return _load_plugin()


# --- the tokenizer and the block parser -------------------------------------------
# Each directive as (the names of the blocks around it, its words).
Read = List[Tuple[Tuple[str, ...], List[str]]]
READ_CASES: List[Tuple[str, str, Read]] = [
    (
        # Only where a word could start: inside quotes or a word it is text.
        "hash-starts-a-comment-only-where-a-word-starts",
        "a \"x#y\" 'p#q' m#n;# c ;\nb 1; #c\n#c ;\nc 2;# no newline at the end",
        [((), ["a", "x#y", "p#q", "m#n"]), ((), ["b", "1"]), ((), ["c", "2"])],
    ),
    (
        # \" \' \\ \t \r \n decode; any other escape keeps its backslash, and
        # a quote inside a word is text.
        "escapes-decode-as-nginx-decodes-them",
        r"""return "q\"q" 'q\'q' x\\y x\#y "t\tt" a"b x\;y "a\zb";""",
        [((), ["return", 'q"q', "q'q", "x\\y", "x\\#y", "t\tt", 'a"b', "x\\;y", "a\\zb"])],
    ),
    (
        "a-quoted-word-keeps-its-semicolons-hashes-and-newlines",
        'set $v "a;b\n#c" ;',
        [((), ["set", "$v", "a;b\n#c"])],
    ),
    (
        # ${ continues a word; } inside a word is text.
        "braces-inside-a-word",
        "set $v ${uri}x; set $w x}y;",
        [((), ["set", "$v", "${uri}x"]), ((), ["set", "$w", "x}y"])],
    ),
    (
        # A ')' may follow a closing quote, and starts the next word.
        "a-parenthesis-after-a-closing-quote",
        'if ($m = "1") { return 204; }',
        [((), ["if", "($m", "=", "1", ")"]), (("if",), ["return", "204"])],
    ),
    (
        "blocks-carry-their-names",
        "server { listen 1; location / { limit_req zone=a; } }\nmap $a $b { default 1; }",
        [
            ((), ["server"]),
            (("server",), ["listen", "1"]),
            (("server",), ["location", "/"]),
            (("server", "location"), ["limit_req", "zone=a"]),
            ((), ["map", "$a", "$b"]),
            (("map",), ["default", "1"]),
        ],
    ),
    (
        "crlf-line-endings",
        "a 1;\r\n# c\r\nb 2;\r\n",
        [((), ["a", "1"]), ((), ["b", "2"])],
    ),
    (
        # The image replaces this bare placeholder line before nginx reads the
        # file (PROXY_SSL=on). Left in, it would swallow the next directive.
        "the-proxy-ssl-placeholder-reads-as-the-image-renders-it",
        "location / {\n    PROXY_SSL_CONFIG\n    limit_req zone=a;\n}",
        [
            ((), ["location", "/"]),
            (("location",), ["include", "includes/proxy_backend_ssl.conf"]),
            (("location",), ["limit_req", "zone=a"]),
        ],
    ),
]


@pytest.mark.parametrize(
    "text,expected", [c[1:] for c in READ_CASES], ids=[c[0] for c in READ_CASES]
)
def test_reader_reads_the_text_as_nginx_does(plugin: ModuleType, text: str, expected: Read) -> None:
    assert plugin.read_directives(text) == expected


# What nginx -t reports for a file it will not read, and the line it names.
REFUSED_CASES = [
    ("open-quote-at-end", 'add_header X "unterminated;\n', 'expecting ";" or "}" on line 2'),
    ("unterminated-directive", "add_header X y\n", 'expecting ";" or "}" on line 2'),
    ("backslash-at-end", "add_header X y\\", 'expecting ";" or "}" on line 1'),
    ("unclosed-block", "server { listen 1;\n", 'unexpected end of file, expecting "}" on line 2'),
    ("extra-closing-brace", "add_header X y;\n}\n", 'unexpected "}" on line 2'),
    ("brace-closes-a-directive", "server { listen 1 }\n", 'unexpected "}" on line 1'),
    ("empty-directive", "add_header X y;;\n", 'unexpected ";" on line 1'),
    ("block-without-a-name", "{ add_header X y; }\n", 'unexpected "{" on line 1'),
    ("text-after-a-closing-quote", 'add_header X "y"z;\n', 'unexpected "z" on line 1'),
]


@pytest.mark.parametrize(
    "text,message", [c[1:] for c in REFUSED_CASES], ids=[c[0] for c in REFUSED_CASES]
)
def test_reader_refuses_what_nginx_refuses_with_its_words(
    plugin: ModuleType, text: str, message: str
) -> None:
    with pytest.raises(ValueError, match="^unexpected ") as refused:
        plugin.read_directives(text)
    assert str(refused.value).endswith(message)


# --- the zones each directive names ------------------------------------------------
def _zones(
    req: Sequence[str] = (),
    conn: Sequence[str] = (),
    req_zone: Sequence[str] = (),
    conn_zone: Sequence[str] = (),
) -> Dict[str, List[str]]:
    return {
        "limit_req": list(req),
        "limit_conn": list(conn),
        "limit_req_zone": list(req_zone),
        "limit_conn_zone": list(conn_zone),
    }


ZONE_CASES = [
    (
        "hash-inside-a-quoted-key",
        'limit_req_zone "$binary_remote_addr#$server_name" zone=carlos_login:10m rate=10r/s;',
        _zones(req_zone=["carlos_login"]),
    ),
    (
        "hash-inside-a-bare-key",
        "limit_req_zone $binary_remote_addr#$server_name zone=a:10m rate=10r/s;",
        _zones(req_zone=["a"]),
    ),
    (
        "semicolon-inside-a-quoted-key",
        "limit_conn_zone '$binary_remote_addr;x' zone=a:10m;",
        _zones(conn_zone=["a"]),
    ),
    (
        "commented-out-declarations",
        "# limit_req_zone $k zone=a:1m rate=1r/s;\nx 1;# limit_conn_zone $k zone=b:1m;\n",
        _zones(),
    ),
    (
        "parameters-in-any-order-after-the-key",
        "limit_req_zone $k rate=1r/s zone=a:1m;\nlimit_req burst=5 zone=a nodelay;",
        _zones(req=["a"], req_zone=["a"]),
    ),
    (
        # nginx strips the quotes from an argument before it reads zone=.
        "quoted-arguments",
        'limit_req_zone $k "zone=a:1m" rate=1r/s;\nlimit_req "zone=a";\n'
        "limit_conn_zone $k 'zone=b:1m';\nlimit_conn \"b\" 1;",
        _zones(req=["a"], conn=["b"], req_zone=["a"], conn_zone=["b"]),
    ),
    (
        # The first argument is the key, whatever it looks like.
        "the-key-is-never-the-zone",
        "limit_req_zone zone=x:1m zone=a:1m rate=1r/s;",
        _zones(req_zone=["a"]),
    ),
    (
        # nginx reads each zone= of a declaration in turn and names the zone
        # after the last one: zone=a:1m zone=b:1m declares b alone, and a name
        # given twice in one declaration is declared once.
        "the-last-zone-of-a-declaration-names-it",
        "limit_req_zone $k zone=a:1m zone=b:1m;\n"
        "limit_req_zone $k zone=c:1m zone=c:1m;\n"
        "limit_req_zone $k zone=:1m zone=d:1m;",
        _zones(req_zone=["b", "c", "d"]),
    ),
    (
        # nginx refuses a declaration over any zone=NAME without :SIZE ("invalid
        # zone size"), even one a later zone= would replace, and over a last
        # zone= with no name ("must have "zone" parameter").
        "a-declaration-nginx-refuses-declares-nothing",
        "limit_req_zone $k zone=a rate=1r/s;\nlimit_conn_zone $k zone=b;\n"
        "limit_req_zone $k zone=c zone=d:1m;\nlimit_req_zone $k zone=e:1m zone=:1m;",
        _zones(),
    ),
    (
        # nginx takes a declaration only at http level ("not allowed here").
        "declarations-count-only-outside-every-block",
        "server { limit_req_zone $k zone=a:1m rate=1r/s; limit_req zone=a; }",
        _zones(req=["a"]),
    ),
    (
        # Each zone= of a limit_req needs a declaration ("zero size ... zone").
        "every-zone-a-limit-req-names",
        "limit_req zone=a zone=b;",
        _zones(req=["a", "b"]),
    ),
    (
        # limit_req and limit_conn apply zones at http, server and location
        # level. Inside a map block the same words are a map entry.
        "zones-apply-at-http-server-and-location-level",
        "limit_req zone=h;\n"
        "server { limit_conn s 1; location / { location /x { limit_req zone=l; } } }\n"
        "map $a $b { limit_req zone=m; }",
        _zones(req=["h", "l"], conn=["s"]),
    ),
    (
        "names-keep-their-case-and-repeats",
        "limit_req_zone $k zone=SITE:1m rate=1r/s;\n"
        "limit_req_zone $k zone=site:1m rate=1r/s;\n"
        "limit_req_zone $k zone=SITE:1m rate=1r/s;",
        _zones(req_zone=["SITE", "site", "SITE"]),
    ),
    (
        "look-alike-directives-and-quoted-text-name-no-zone",
        "limit_req_status 429;\nlimit_conn_status 429;\nlimit_req_log_level warn;\n"
        'limit_req_dry_run on;\nlimit_conn_dry_run on;\nadd_header X "limit_req zone=q";',
        _zones(),
    ),
    ("empty-file", "", _zones()),
]


@pytest.mark.parametrize(
    "text,expected", [c[1:] for c in ZONE_CASES], ids=[c[0] for c in ZONE_CASES]
)
def test_zone_names_are_read_as_nginx_reads_them(
    plugin: ModuleType, text: str, expected: Dict[str, List[str]]
) -> None:
    assert plugin.zone_uses(text) == expected


def test_the_shipped_files_declare_each_applied_zone_once_by_its_directive(
    plugin: ModuleType,
) -> None:
    uses = [plugin.zone_uses((WAF / name).read_text(encoding="utf-8")) for name in WAF_FILES]

    def every(directive: str) -> List[str]:
        return [zone for use in uses for zone in use[directive]]

    assert "carlos_wsrevoke" in every("limit_req_zone")
    assert sorted(set(every("limit_req"))) == sorted(every("limit_req_zone"))
    assert sorted(set(every("limit_conn"))) == sorted(every("limit_conn_zone"))


# --- the filter the zone check calls ---------------------------------------------------
def test_the_filter_merges_the_files_in_order_and_names_a_file_nginx_cannot_read(
    plugin: ModuleType,
) -> None:
    filters = plugin.FilterModule().filters()
    assert set(filters) == {"carlos_nginx_zones"}
    read = filters["carlos_nginx_zones"]
    zones = read(
        {
            "waf/default.conf.template": "server { limit_req zone=a; limit_conn b 1; }",
            "waf/nginx-limits.conf": "limit_req_zone $k zone=a:1m rate=1r/s;",
            "waf/nginx-headers.conf": (
                "limit_conn_zone $k zone=b:1m; limit_req_zone $k zone=c:1m rate=1r/s;"
            ),
        }
    )
    merged = _zones(req=["a"], conn=["b"], req_zone=["a", "c"], conn_zone=["b"])
    assert zones == {**merged, "errors": []}
    zones = read(
        {
            "waf/nginx-limits.conf": "limit_req_zone $k zone=a:1m rate=1r/s;",
            "waf/nginx-headers.conf": 'add_header X "open;\n',
        }
    )
    # A file nginx cannot parse names no zones: what follows its error is unknown.
    error = 'unexpected end of file, expecting ";" or "}" on line 2'
    assert zones == {**_zones(req_zone=["a"]), "errors": [f"waf/nginx-headers.conf: {error}"]}
