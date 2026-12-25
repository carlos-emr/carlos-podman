# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Front-door configuration contract: WAF throttles, refusals and client address.

Static checks over the files the role installs verbatim (conf/waf/,
conf/tomcat/server.xml) and the templates that wire them in. They pin:

- routing: which nginx location — and so which limit_req zone, or which
  refusal — a request path lands in, including the path-parameter and case
  variants Tomcat would still route to the same action. nginx takes the
  FIRST matching regex location, so the table below is evaluated in file
  order, exactly as nginx does;
- the client address: nginx SETS X-Forwarded-For to the TCP peer (never
  appends to a client-supplied value, never rewrites $remote_addr from a
  header), Tomcat's RemoteIpValve trusts that header only from the pod
  network, and the application's own proxy trust stays empty. Together these
  are what make the address the rate limiters, the login lockout and the
  audit trail see non-spoofable;
- the edges: the catch-all 444 server, the absence of a Host-built redirect,
  rejectSuspiciousURIs on every Tomcat connector (CARLOS and DrugRef), the
  CRS exclusions and the request body/content-type settings;
- the CRS policy the Debian package sets: the argument limit, the allowed
  HTTP methods and the CDS chunk upload's octet-stream exception, whose
  route/method/content-type scoping is evaluated against a request table;
- the CSRF-TOKEN exemption, which REQUEST-900 grants per request and only to
  a value with CSRFGuard's token shape, evaluated against a value table.

The behaviour itself was checked against the pinned image (nginx -t plus live
requests) when these files were written; these tests keep the files from
drifting away from that.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, unquote

import pytest

ROOT = Path(__file__).resolve().parents[2]
WAF = ROOT / "conf" / "waf"
TEMPLATE = WAF / "default.conf.template"
LIMITS = WAF / "nginx-limits.conf"
EXCLUSIONS = WAF / "RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf"
BEFORE_CRS = WAF / "REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf"
SERVER_XML = ROOT / "conf" / "tomcat" / "server.xml"
DRUGREF_SERVER_XML = ROOT / "conf" / "drugref" / "server.xml"
ROLE = ROOT / "ansible" / "roles" / "carlos_podman"
WAF_POD = ROLE / "templates" / "carlos-waf.yaml.j2"
PROPERTIES = ROLE / "templates" / "carlos.properties.j2"
INSTANCE_TASKS = ROLE / "tasks" / "instance.yml"

# Environment the image itself defines (its Dockerfile ENV), which the
# template may reference without the pod spec setting it. The entrypoint's
# envsubst leaves an UNDEFINED ${NAME} in place, and nginx then refuses to
# start, so every other ${NAME} must come from the pod spec.
IMAGE_ENV = {
    "SSL_DH_BITS",
    "SSL_PREFER_CIPHERS",
    "SSL_VERIFY",
    "SSL_VERIFY_DEPTH",
    "NGINX_X_FORWARDED_PROTO",
}


# --- a small nginx config reader ------------------------------------------------
class Directive:
    def __init__(self, name: str, args: List[str], block: Optional[List[Directive]]) -> None:
        self.name = name
        self.args = args
        self.block = block

    def find(self, name: str) -> List[Directive]:
        return [d for d in (self.block or []) if d.name == name]

    def walk(self) -> List[Directive]:
        out = []
        for d in self.block or []:
            out.append(d)
            out.extend(d.walk())
        return out


# Quoted strings, then a comment (a '#' where a token would start, to end of
# line), then words (which may embed the entrypoint's ${NAME} placeholders,
# braces and all, and a '#' after their first character), then the
# structural characters. Matching quoted strings first keeps a '#' inside one
# from being read as a comment, as nginx reads it.
_TOKEN = re.compile(
    r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\''
    r"|#[^\n]*"
    r"|(?:\$\{[A-Za-z0-9_]+\}|[^\s{};\"'])+"
    r"|[{};]"
)


# What nginx accepts straight after a closing quote; anything else, a '#'
# included, it refuses as "unexpected" (ngx_conf_read_token's need_space).
_AFTER_QUOTE = frozenset(" \t\r\n;{)")


def _tokens(text: str) -> List[str]:
    # As the image's PROXY_SSL=on step does (sed over the rendered file).
    text = re.sub(
        r"(?m)^([ \t]*)PROXY_SSL_CONFIG[ \t]*$", r"\1include includes/proxy_backend_ssl.conf;", text
    )
    tokens = []
    for match in _TOKEN.finditer(text):
        tok = match.group()
        if tok[0] in "\"'":
            after = text[match.end() : match.end() + 1]
            assert not after or after in _AFTER_QUOTE, f"{after!r} after a closing quote: {tok}"
        if not tok.startswith("#"):
            tokens.append(tok)
    return tokens


def _parse(text: str) -> Directive:
    stack: List[Directive] = [Directive("<root>", [], [])]
    words: List[str] = []
    for tok in _tokens(text):
        if tok == "{":
            d = Directive(words[0], words[1:], [])
            stack[-1].block.append(d)  # type: ignore[union-attr]
            stack.append(d)
            words = []
        elif tok == "}":
            assert not words, f"unterminated directive before '}}': {words}"
            stack.pop()
        elif tok == ";":
            stack[-1].block.append(Directive(words[0], words[1:], None))  # type: ignore[union-attr]
            words = []
        else:
            words.append(tok[1:-1] if tok[0] in "\"'" else tok)
    assert len(stack) == 1 and not words, "unbalanced braces"
    return stack[0]


def test_reader_treats_hash_as_nginx_does() -> None:
    # A '#' starts a comment only where a token could start; inside a quoted
    # string or a word it is an ordinary character.
    text = 'add_header X "a # b";  # comment\nset $v x#y;# comment\n# comment\nkeepalive 1;'
    assert [(d.name, d.args) for d in _parse(text).walk()] == [
        ("add_header", ["X", "a # b"]),
        ("set", ["$v", "x#y"]),
        ("keepalive", ["1"]),
    ]


def test_reader_accepts_separators_after_a_closing_quote() -> None:
    # Whitespace, ';', '{' or end of input may follow a quoted string.
    text = 'add_header X "a"\n;\nlocation "/x"{ return 204; }\nset $v \'y\' ;'
    assert [(d.name, d.args) for d in _parse(text).walk()] == [
        ("add_header", ["X", "a"]),
        ("location", ["/x"]),
        ("return", ["204"]),
        ("set", ["$v", "y"]),
    ]


@pytest.mark.parametrize(
    "text",
    [
        'add_header X "a # b"# comment\n;',
        'add_header X "a"x;',
        'add_header X "a""b";',
        "location /x { add_header X 'a'}",
    ],
    ids=["hash", "word", "quote", "brace"],
)
def test_reader_refuses_text_directly_after_a_closing_quote(text: str) -> None:
    # nginx needs a separator after a closing quote and refuses anything else
    # ("unexpected ..."), so a file this reader accepts must also start nginx.
    with pytest.raises(AssertionError, match="after a closing quote"):
        _parse(text)


@pytest.fixture(scope="module")
def conf() -> Directive:
    return _parse(TEMPLATE.read_text(encoding="utf-8"))


def _servers(conf: Directive) -> List[Directive]:
    return conf.find("server")


def _front_door(conf: Directive) -> Directive:
    doors = [s for s in _servers(conf) if s.find("server_name")[0].args[0] == "${SERVER_NAME}"]
    assert len(doors) == 1, "exactly one server block must carry SERVER_NAME"
    return doors[0]


def _route(server: Directive, path: str) -> Tuple[str, Optional[str]]:
    """The first matching regex location's outcome, as nginx picks it.

    Returns ("return", code) for a refusal, ("zone", name) for a throttled
    proxy, or ("proxy", None) for the unthrottled `location /`.
    """
    chosen = None
    for loc in server.find("location"):
        if loc.args[0] in ("~", "~*"):
            flags = re.IGNORECASE if loc.args[0] == "~*" else 0
            if re.search(loc.args[1], path, flags):
                chosen = loc
                break
    if chosen is None:
        chosen = [loc for loc in server.find("location") if loc.args == ["/"]][0]
    ret = chosen.find("return")
    if ret:
        return ("return", ret[0].args[0])
    lim = chosen.find("limit_req")
    if lim:
        return ("zone", lim[0].args[0].split("=", 1)[1])
    assert chosen.find("proxy_pass"), f"location {chosen.args} neither refuses nor proxies"
    return ("proxy", None)


# --- routing ---------------------------------------------------------------------
def _zone(name: str) -> tuple:
    """The `_route` result for a location throttled by limit_req zone `name`."""
    return ("zone", name)


# Expected outcomes, named so each route row reads as "path -> zone".
SIGN_IN_ZONE = _zone("carlos_login")
MACHINE_AUTH_ZONE = _zone("carlos_wsauth")
WS_API_ZONE = _zone("carlos_wsapi")
WS_SOAP_ZONE = _zone("carlos_wssoap")
WS_REST_ZONE = _zone("carlos_wsrest")
WS_REVOKE_ZONE = _zone("carlos_wsrevoke")

ROUTES = [
    # human credential routes, incl. the path-parameter and case variants
    # Tomcat still routes to the same action
    ("/carlos/login", SIGN_IN_ZONE),
    ("/carlos/LOGIN", SIGN_IN_ZONE),
    ("/carlos;jsessionid=AB12/login", SIGN_IN_ZONE),
    ("/carlos/login;jsessionid=AB12", SIGN_IN_ZONE),
    ("/carlos/forcepasswordreset", SIGN_IN_ZONE),
    ("/carlos/forcepasswordresetSubmit", SIGN_IN_ZONE),
    ("/carlos/mfa/loginMfa", SIGN_IN_ZONE),
    ("/carlos/mfa;x/loginMfa", SIGN_IN_ZONE),
    # the login page's own assets and the rest of the MFA UI stay out
    ("/carlos/loginResource/carlos.css", ("proxy", None)),
    ("/carlos/mfa/setupMfa", ("proxy", None)),
    # machine credential routes
    ("/carlos/ws/LoginService", MACHINE_AUTH_ZONE),
    ("/carlos/ws;x/LoginService", MACHINE_AUTH_ZONE),
    ("/carlos/ws/oauth/initiate", MACHINE_AUTH_ZONE),
    ("/carlos/ws/oauth/token", MACHINE_AUTH_ZONE),
    # OAuth data API and consent page
    ("/carlos/ws/services/demographics", WS_API_ZONE),
    ("/carlos/ws/oauth/authorize", WS_API_ZONE),
    # session REST API, before the SOAP catch-all
    ("/carlos/ws/rs/forms/allEncounterForms", WS_REST_ZONE),
    ("/carlos/ws;x/rs;y/demographics", WS_REST_ZONE),
    ("/carlos/ws/rs", WS_REST_ZONE),
    # SOAP token revocation has a zone of its own, so the rest of /ws/rs from the
    # same address cannot use up the budget an administrator needs to revoke
    ("/carlos/ws/rs/soapTokens", WS_REVOKE_ZONE),
    ("/carlos/ws/rs/soapTokens/", WS_REVOKE_ZONE),
    ("/carlos/ws;x/rs;y/soapTokens;z", WS_REVOKE_ZONE),
    ("/carlos;jsessionid=AB12/ws/rs/soapTokens", WS_REVOKE_ZONE),
    ("/CARLOS/WS/RS/SOAPTOKENS", WS_REVOKE_ZONE),
    ("/carlos/ws/rs/soapTokensx", WS_REST_ZONE),
    ("/carlos/ws/rs/x/soapTokens", WS_REST_ZONE),
    # every other SOAP service
    ("/carlos/ws/DemographicService", WS_SOAP_ZONE),
    ("/carlos/ws", WS_SOAP_ZONE),
    # refused at the edge
    ("/carlos/ws/SystemInfoService", ("return", "404")),
    ("/carlos/monitoring", ("return", "404")),
    ("/carlos/MONITORING", ("return", "404")),
    ("/carlos;jsessionid=AB12/monitoring", ("return", "404")),
    ("/carlos/monitoring/sessions", ("return", "404")),
    # the path-normalisation guard: shapes nginx and Tomcat resolve differently
    ("/carlos/.;x/login", ("return", "400")),
    ("/carlos/..;x/carlos/login", ("return", "400")),
    ("/carlos/;x/login", ("return", "400")),
    ("/carlos/;x/monitoring", ("return", "400")),
    ("/;x/carlos/login", ("return", "400")),
    # the clinical application itself is not throttled at the edge
    ("/carlos/", ("proxy", None)),
    ("/carlos/provider/providercontrol", ("proxy", None)),
    ("/carlos/file.;x", ("proxy", None)),
    ("/carlos/wsfoo", ("proxy", None)),
]


@pytest.mark.parametrize("path,expected", ROUTES, ids=[p for p, _ in ROUTES])
def test_route_lands_in_the_expected_location(conf: Directive, path: str, expected: tuple) -> None:
    assert _route(_front_door(conf), path) == expected


def test_path_guard_is_the_first_regex_location(conf: Directive) -> None:
    # Any regex location above it would see the hostile shapes first.
    regex = [loc for loc in _front_door(conf).find("location") if loc.args[0] in ("~", "~*")]
    assert regex[0].find("return")[0].args == ["400"]


def _zone_name(zone: Directive) -> str:
    """`limit_req_zone $key zone=NAME:SIZE ...` -> NAME."""
    return zone.args[1].split("=", 1)[1].split(":", 1)[0]


def test_every_zone_used_is_declared_and_every_declared_zone_used(conf: Directive) -> None:
    limits = _parse(LIMITS.read_text(encoding="utf-8"))
    declared_req = {_zone_name(d) for d in limits.find("limit_req_zone")}
    declared_conn = {_zone_name(d) for d in limits.find("limit_conn_zone")}
    used_req = {d.args[0].split("=", 1)[1] for d in conf.walk() if d.name == "limit_req"}
    used_conn = {d.args[0] for d in conf.walk() if d.name == "limit_conn"}
    assert used_req == declared_req
    assert used_conn == declared_conn
    # Every zone keys on the TCP peer: never a header-derived variable.
    for d in limits.find("limit_req_zone") + limits.find("limit_conn_zone"):
        assert d.args[0] == "$binary_remote_addr"
    # 429, not nginx's default 503 ("backend down" to the monitor and users).
    assert [d.args for d in limits.find("limit_req_status")] == [["429"]]
    assert [d.args for d in limits.find("limit_conn_status")] == [["429"]]


def test_debian_parity_rates_and_bursts(conf: Directive) -> None:
    limits = _parse(LIMITS.read_text(encoding="utf-8"))
    rates = {_zone_name(d): d.args[2].split("=", 1)[1] for d in limits.find("limit_req_zone")}
    assert rates == {
        "carlos_login": "10r/s",
        "carlos_wsauth": "10r/s",
        "carlos_wsapi": "20r/s",
        "carlos_wssoap": "20r/s",
        "carlos_wsrest": "50r/s",
        "carlos_wsrevoke": "1r/s",
    }
    bursts: Dict[str, str] = {}
    for d in conf.walk():
        if d.name == "limit_req":
            zone = d.args[0].split("=", 1)[1]
            bursts[zone] = d.args[1]
            assert d.args[2] == "nodelay"
    assert bursts["carlos_login"] == "burst=20"
    assert bursts["carlos_wsauth"] == "burst=20"
    assert bursts["carlos_wsapi"] == "burst=40"
    assert bursts["carlos_wssoap"] == "burst=40"
    assert bursts["carlos_wsrest"] == "burst=200"
    assert bursts["carlos_wsrevoke"] == "burst=20"


# --- the client address ----------------------------------------------------------
def test_x_forwarded_for_is_set_to_the_peer_not_appended(conf: Directive) -> None:
    door = _front_door(conf)
    headers = {d.args[0].lower(): d.args[1] for d in door.find("proxy_set_header")}
    assert headers["x-forwarded-for"] == "$remote_addr"
    assert headers["x-real-ip"] == "$remote_addr"
    text = TEMPLATE.read_text(encoding="utf-8")
    code = "\n".join(re.sub(r"(^|\s)#.*$", "", line) for line in text.splitlines())
    assert "$proxy_add_x_forwarded_for" not in code
    assert "$http_x_forwarded_for" not in code
    # No header may rewrite $remote_addr (the key of every throttle and the
    # value nginx forwards), and the image's proxy_backend.conf, which does
    # both of the above, must not be pulled back in.
    for directive in ("real_ip_header", "set_real_ip_from", "real_ip_recursive"):
        assert not [d for d in conf.walk() if d.name == directive], directive
    assert not [d for d in conf.walk() if d.name == "include" and "proxy_backend.conf" in d.args[0]]


def test_no_location_drops_the_inherited_proxy_headers(conf: Directive) -> None:
    # nginx drops EVERY inherited proxy_set_header in a block that declares
    # one of its own: a location that did so would forward the client's own
    # X-Forwarded-For untouched, which Tomcat's valve then believes.
    # add_header has the same rule and would drop the security headers.
    for loc in _front_door(conf).find("location"):
        assert not loc.find("proxy_set_header"), loc.args
        assert not loc.find("add_header"), loc.args
    assert not [d for d in conf.walk() if d.name == "add_header"]


def test_tomcat_trusts_forwarded_headers_only_from_the_pod_network() -> None:
    root = ET.parse(SERVER_XML).getroot()  # noqa: S314 — the repo's own file
    valves = [v for v in root.iter("Valve") if v.get("className", "").endswith("RemoteIpValve")]
    assert len(valves) == 1
    valve = valves[0]
    assert valve.get("remoteIpHeader") == "X-Forwarded-For"
    assert valve.get("internalProxies") == r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    assert valve.get("trustedProxies") is None


def test_application_proxy_trust_stays_empty() -> None:
    # The valve already resolved (and removed) X-Forwarded-For before any
    # filter runs; a second trust list in CARLOS would be one more thing to
    # keep in step with the edge subnet.
    props = PROPERTIES.read_text(encoding="utf-8")
    assert re.search(r"(?m)^WAF_TRUSTED_PROXY_IPS=$", props)
    assert re.search(r"(?m)^WAF_TRUSTED_PROXY_CIDRS=$", props)
    assert re.search(r"(?m)^login_local_ip=$", props)
    assert len(re.findall(r"(?m)^\s*login_local_ip\s*=", props)) == 1


def test_in_app_rate_limits_match_the_war_defaults() -> None:
    props = PROPERTIES.read_text(encoding="utf-8")

    def value(key: str) -> str:
        found = re.findall(rf"(?m)^{key}=(.*)$", props)
        assert len(found) == 1, key
        return found[0]

    assert value("WAF_RATE_LIMIT_ENABLED") == (
        "{{ carlos_rate_limit_enabled | bool | ternary('true', 'false') }}"
    )
    assert value("WAF_RATE_LIMIT_MODE") == "{{ carlos_rate_limit_mode }}"
    assert value("WAF_RATE_LIMIT_DEFAULT_REQUESTS") == "3000"
    assert value("WAF_RATE_LIMIT_DEFAULT_WINDOW_SECONDS") == "60"
    assert value("WAF_RATE_LIMIT_PATHS") == (
        "/login=30/60,/mfa/=30/60,/forcepasswordreset=10/60,"
        "/forcepasswordresetSubmit=10/60,/ws/LoginService=30/60,/ws/oauth/=60/60,"
        "/lab/CMLlabUpload=30/60,/lab/newLabUpload=30/60,/ws/rs/soapTokens=30/60,"
        "/ws/=1200/60"
    )
    # Revocation is counted on its own tier alone, so the address's other traffic
    # cannot use up the global allowance and have the app refuse it.
    assert value("WAF_RATE_LIMIT_INDEPENDENT_PATHS") == "/ws/rs/soapTokens"
    # Loopback only: in-pod probes. Never the pod network the WAF comes from.
    assert value("WAF_RATE_LIMIT_EXEMPT_IPS") == "127.0.0.1,::1,0:0:0:0:0:0:0:1"


# --- the edges -------------------------------------------------------------------
def test_catch_all_default_server_closes_unknown_hosts(conf: Directive) -> None:
    tls = [s for s in _servers(conf) if s.find("listen")[0].args[0] == "${SSL_PORT}"]
    defaults = [s for s in tls if "default_server" in s.find("listen")[0].args]
    assert len(defaults) == 1
    catch_all = defaults[0]
    assert catch_all.find("server_name")[0].args == ["_"]
    assert catch_all.find("return")[0].args == ["444"]
    door = _front_door(conf)
    assert "default_server" not in door.find("listen")[0].args
    assert door.find("server_name")[0].args == ["${SERVER_NAME}", "${CARLOS_SERVER_ALIASES}"]


def test_no_redirect_is_built_from_the_client_host(conf: Directive) -> None:
    for d in conf.walk():
        if d.name == "return" and d.args[0] in ("301", "302", "303", "307", "308"):
            raise AssertionError(f"unexpected redirect {d.args}")
        if d.name == "rewrite":
            raise AssertionError(f"unexpected rewrite {d.args}")
    # The plain listener serves nothing but the image's /healthz include.
    plain = [s for s in _servers(conf) if s.find("listen")[0].args[0] == "${PORT}"]
    assert len(plain) == 1
    root = [loc for loc in plain[0].find("location") if loc.args == ["/"]][0]
    assert root.find("return")[0].args == ["444"]
    assert not [d for d in plain[0].walk() if d.name == "proxy_pass"]


def test_template_references_only_defined_environment(conf: Directive) -> None:
    text = TEMPLATE.read_text(encoding="utf-8")
    code = "\n".join(re.sub(r"(^|\s)#.*$", "", line) for line in text.splitlines())
    used = set(re.findall(r"\$\{([A-Z_][A-Z0-9_]*)\}", code))
    pod = WAF_POD.read_text(encoding="utf-8")
    spec_env = set(re.findall(r"(?m)^\s*- name: ([A-Z_][A-Z0-9_]*)\s*$", pod))
    assert used - spec_env - IMAGE_ENV == set()
    # The image's PROXY_SSL step sed-replaces this bare token with the
    # backend TLS include; it must stay exactly once, on its own line.
    assert re.findall(r"(?m)^[ \t]*PROXY_SSL_CONFIG[ \t]*$", text) == ["    PROXY_SSL_CONFIG"]
    assert text.count("PROXY_SSL_CONFIG") == 1
    door = _front_door(conf)
    assert ["includes/proxy_backend_ssl.conf"] in [d.args for d in door.find("include")]


def test_pod_mounts_and_installs_the_front_door_files() -> None:
    pod = WAF_POD.read_text(encoding="utf-8")
    for mount, sub in (
        ("/etc/nginx/templates/conf.d/default.conf.template", "default.conf.template"),
        ("/etc/nginx/conf.d/nginx-limits.conf", "nginx-limits.conf"),
        ("/etc/nginx/conf.d/nginx-headers.conf", "nginx-headers.conf"),
    ):
        assert re.search(
            rf"mountPath: {re.escape(mount)}\n\s+subPath: {re.escape(sub)}\n\s+readOnly: true", pod
        ), mount
    tasks = INSTANCE_TASKS.read_text(encoding="utf-8")
    for name in ("waf/default.conf.template", "waf/nginx-limits.conf"):
        # installed AND drift-checked
        assert len(re.findall(rf"(?m)^\s+- {re.escape(name)}$", tasks)) == 2, name


def test_zone_check_refuses_before_the_play_moves_any_data() -> None:
    # The zone check stops the play. If it ran after the document-store
    # renames, a refusal would leave the store at its new path while the pod
    # specs (rendered much later) still mount the old one.
    names = re.findall(r"(?m)^- name: (.+)$", INSTANCE_TASKS.read_text(encoding="utf-8"))
    check = names.index("Refuse a WAF server template that applies an undeclared throttling zone")
    data_moves = [i for i, name in enumerate(names) if name.startswith("Rename ")]
    assert data_moves, "the document-store renames are expected in instance.yml"
    assert check < min(data_moves)
    install = names.index("Install verbatim conf files (never overwritten — local edits survive)")
    assert check < install
    assert check < names.index("Render the pod specs")


def _pod_env(name: str) -> str:
    pod = WAF_POD.read_text(encoding="utf-8")
    m = re.search(rf'- name: {name}\n\s+value: "([^"]*)"', pod)
    assert m, name
    return m.group(1)


def test_request_body_and_content_type_settings() -> None:
    assert _pod_env("MODSEC_REQ_BODY_NOFILES_LIMIT") == "16777216"
    types = _pod_env("ALLOWED_REQUEST_CONTENT_TYPE")
    assert types == (
        "|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| "
        "|application/xml| |application/soap+xml| |application/json|"
    )
    # No body parser for it, so every ARGS rule would inspect nothing.
    assert "text/plain" not in types


@pytest.mark.parametrize(
    "server_xml,minimum",
    [(SERVER_XML, 2), (DRUGREF_SERVER_XML, 1)],
    ids=["carlos", "drugref"],
)
def test_every_tomcat_connector_rejects_suspicious_uris(server_xml: Path, minimum: int) -> None:
    # The Debian package serves DrugRef from the same strict connector as
    # CARLOS; here it has its own Tomcat, which must parse paths as strictly.
    connectors = list(ET.parse(server_xml).getroot().iter("Connector"))  # noqa: S314 — repo file
    assert len(connectors) >= minimum
    for c in connectors:
        assert c.get("rejectSuspiciousURIs") == "true", c.get("port")
        assert c.get("relaxedPathChars") is None, c.get("port")
        assert c.get("relaxedQueryChars") is None, c.get("port")


def test_global_crs_exclusions_are_the_anchored_session_cookie_only() -> None:
    # Every statement in the file, so any further exclusion fails here until
    # it is reviewed: these apply to every request on every route, and the
    # per-request tests read REQUEST-900, not this file. Not among them:
    # CSRFGuard's session key (OWASP_CSRFTOKEN), which never appears in a
    # request; an unanchored /JSESSIONID/, which would blind the groups to any
    # cookie CONTAINING the name; and !ARGS:CSRF-TOKEN, which cannot look at
    # the request and so would exempt any VALUE of the token on every route and
    # method, including the GETs and routes CSRFGuard never validates. The
    # token is exempted per request in REQUEST-900, only in its own shape.
    assert _statements(EXCLUSIONS) == [
        ["SecRuleUpdateTargetByTag", "attack-sqli", "!REQUEST_COOKIES:/^JSESSIONID$/"],
        ["SecRuleUpdateTargetByTag", "attack-xss", "!REQUEST_COOKIES:/^JSESSIONID$/"],
    ]


# --- CRS policy: Debian parity ----------------------------------------------------
def test_argument_limit_matches_debian() -> None:
    # Debian main.conf: SecArgumentsLimit 2000, with rule 200007 refusing a
    # body at that count. The image renders both from this one variable.
    assert _pod_env("MODSEC_ARGUMENTS_LIMIT") == "2000"


def test_allowed_methods_are_debians() -> None:
    # Debian crs-overrides.conf, id 10110. CRS rule 911100 refuses the rest.
    methods = _pod_env("ALLOWED_METHODS")
    assert methods == "GET HEAD POST OPTIONS PUT DELETE PATCH"
    assert not {"TRACE", "CONNECT"} & set(methods.split())


# A small reader for the ModSecurity rule files: one statement per directive,
# backslash continuations joined, chained SecRules grouped behind their head.
_SECLANG_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|\S+')


class SecRule:
    """One statement: a SecRule's target, operator and actions (else empty)."""

    def __init__(self, words: List[str]) -> None:
        self.directive = words[0]
        self.target = self.operator = actions = ""
        if self.directive == "SecRule":
            self.target, self.operator = words[1], words[2]
            actions = words[3] if len(words) > 3 else ""
        elif self.directive == "SecAction":
            actions = words[1]
        self.actions = _split_actions(actions)

    def action(self, name: str) -> List[str]:
        return [v for k, v in self.actions if k == name and v is not None]

    @property
    def flags(self) -> List[str]:
        return [k for k, v in self.actions if v is None]


def _split_actions(text: str) -> List[Tuple[str, Optional[str]]]:
    """`a,b:c,setvar:'x=y,z'` -> [(a, None), (b, c), (setvar, x=y,z)]."""
    out: List[Tuple[str, Optional[str]]] = []
    for m in re.finditer(r"\s*([a-zA-Z]+)(?::('(?:[^'\\]|\\.)*'|[^,]*))?\s*(?:,|$)", text):
        value = m.group(2)
        if value is not None and value.startswith("'"):
            value = value[1:-1]
        out.append((m.group(1), value))
    return out


def _statements(path: Path) -> List[List[str]]:
    """Each directive in a rule file as its words, quotes removed."""
    text = re.sub(r"\\\n\s*", " ", path.read_text(encoding="utf-8"))
    return [
        [w[1:-1] if w.startswith('"') else w for w in _SECLANG_TOKEN.findall(line)]
        for line in (raw.strip() for raw in text.splitlines())
        if line and not line.startswith("#")
    ]


def _rule_chains(path: Path) -> List[List[SecRule]]:
    chains: List[List[SecRule]] = []
    open_chain = False
    for words in _statements(path):
        rule = SecRule(words)
        if open_chain:
            assert rule.directive == "SecRule", f"chain broken by {rule.directive}"
            chains[-1].append(rule)
        else:
            chains.append([rule])
        open_chain = "chain" in rule.flags
    assert not open_chain, "the last chain is unterminated"
    return chains


def _selector(rule: SecRule) -> str:
    """`TARGET OPERATOR`, as the rule file spells them."""
    return f"{rule.target} {rule.operator}"


def _chain(chains: List[List[SecRule]], rule_id: str) -> List[SecRule]:
    found = [c for c in chains if c[0].action("id") == [rule_id]]
    assert len(found) == 1, rule_id
    return found[0]


class OpaqueBody:
    """A raw body of `size` bytes. The rules only ever take its length."""

    def __init__(self, size: int) -> None:
        self.size = size

    def __len__(self) -> int:
        return self.size


# ModSecurity's view of one request, as the rules below read it.
class Request:
    def __init__(
        self,
        uri: str,
        method: str,
        headers: List[Tuple[str, str]],
        body: int,
        form: Optional[List[Tuple[str, str]]] = None,
    ) -> None:
        path, _, query = uri.partition("?")
        self.vars = {
            "REQUEST_METHOD": [method],
            "REQUEST_URI_RAW": [uri],
            # libmodsecurity decodes the path for REQUEST_FILENAME
            "REQUEST_FILENAME": [unquote(path)],
            "REQUEST_BODY": [OpaqueBody(body)],
        }
        # collection keys match case-insensitively
        args_get = [(k.lower(), v) for k, v in parse_qsl(query, keep_blank_values=True)]
        args_post = [(k.lower(), v) for k, v in form or []]
        self.collections = {
            "ARGS_GET": args_get,
            "ARGS_POST": args_post,
            "ARGS": args_get + args_post,
            "REQUEST_HEADERS": [(k.lower(), v) for k, v in headers],
        }
        self.tx: Dict[str, str] = {}
        # ctl: actions the rules ran, in order (they change this transaction only)
        self.ctl: List[str] = []

    def values(self, target: str) -> list:
        name, _, key = target.lstrip("&").partition(":")
        if name == "TX":
            found = [self.tx[key.lower()]] if key.lower() in self.tx else []
        elif name in self.collections:
            found = [v for k, v in self.collections[name] if k == key.lower()]
        else:
            found = self.vars[name]
        return [str(len(found))] if target.startswith("&") else found


def _transform(value, rule: SecRule) -> str:
    for t in rule.action("t"):
        if t == "lowercase":
            value = value.lower()
        elif t == "length":
            value = str(len(value))
        else:
            assert t == "none", f"unmodelled transformation {t}"
    assert isinstance(value, str), "a rule reads the raw body other than by its length"
    return value


def _pcre(pattern: str) -> str:
    """A rule's @rx pattern in Python's dialect (PCRE's \\z is Python's \\Z)."""
    # PCRE's own \Z also matches before a final newline; Python's does not.
    assert "\\Z" not in pattern, f"unmodelled anchor \\Z in {pattern}"
    return pattern.replace("\\z", "\\Z")


def _operator_matches(operator: str, value: str) -> bool:
    negated = operator.startswith("!")
    name, _, arg = operator.lstrip("!").partition(" ")
    if name == "@streq":
        hit = value == arg
    elif name == "@rx":
        # libmodsecurity compiles every @rx with DOTALL and MULTILINE (checked
        # against the pinned image): ^ and $ also match at each line break
        # inside the value, so only \A and \z anchor the whole value.
        hit = re.search(_pcre(arg), value, re.DOTALL | re.MULTILINE) is not None
    elif name == "@eq":
        hit = int(value or 0) == int(arg)
    elif name == "@gt":
        hit = int(value or 0) > int(arg)
    else:
        raise AssertionError(f"unmodelled operator {name}")
    return hit != negated


def _apply(chain: List[SecRule], request: Request) -> Optional[str]:
    """Run one chain. Returns the deny status when it fires, else None."""
    for rule in chain:
        values = [_transform(v, rule) for v in request.values(rule.target)]
        if not any(_operator_matches(rule.operator, v) for v in values):
            return None
        for setvar in rule.action("setvar"):
            name, _, value = setvar.partition("=")
            # %{tx.name} macros expand to the transaction's current value
            value = re.sub(r"%\{tx\.([a-z_]+)\}", lambda m: request.tx.get(m.group(1), ""), value)
            request.tx[name.lower().split(".", 1)[1]] = value
        request.ctl.extend(rule.action("ctl"))
    head = chain[0]
    return head.action("status")[0] if "deny" in head.flags else None


ADMITTED = "admitted"
OCTET = "application/octet-stream"
MULTIPART = "multipart/form-data; boundary=b"
CAP = 16 * 1024 * 1024  # the CDS upload service's absolute chunk maximum
CHUNK = "/carlos/form/cdsUpload?operation=chunk&uploadId=u1&offset=0&bytes=4&sha256=0"


def _waf_outcome(uri: str, method: str, headers: List[Tuple[str, str]], body: int) -> str:
    """Phase 1 (900220 from the pod spec, REQUEST-900, CRS 920420), then phase 2."""
    request = Request(uri, method, headers, body)
    request.tx["allowed_request_content_type"] = _pod_env("ALLOWED_REQUEST_CONTENT_TYPE")
    for chain in _rule_chains(BEFORE_CRS):
        phase = chain[0].action("phase")
        if chain[0].directive != "SecRule" or phase != ["1"]:
            continue
        status = _apply(chain, request)
        if status:
            return status
    # CRS 920420: the media type, lowercased, must be |within| the list.
    for value in request.values("REQUEST_HEADERS:Content-Type"):
        mime = re.match(r"^[^;\s]+", value)
        if mime and f"|{mime.group(0).lower()}|" not in request.tx["allowed_request_content_type"]:
            return "920420"
    for chain in _rule_chains(BEFORE_CRS):
        if chain[0].directive == "SecRule" and chain[0].action("phase") == ["2"]:
            status = _apply(chain, request)
            if status:
                return status
    return ADMITTED


def _chunk_post(
    uri: str = CHUNK,
    content_type: str = OCTET,
    method: str = "POST",
    body: int = 4,
    chunked: bool = False,
) -> dict:
    headers = [("Content-Type", content_type)]
    if not chunked:
        headers.append(("Content-Length", str(body)))
    return {"uri": uri, "method": method, "headers": headers, "body": body}


# Each row: a request, then what the WAF does with it. Only the canonical
# chunk POST may carry application/octet-stream; every near miss is refused
# by 920420 exactly as before.
CDS_CASES = [
    ("chunk", _chunk_post(), ADMITTED),
    ("chunk-type-case", _chunk_post(content_type="Application/Octet-Stream"), ADMITTED),
    ("chunk-json-still-allowed", _chunk_post(content_type="application/json"), ADMITTED),
    ("chunk-text-plain", _chunk_post(content_type="text/plain"), "920420"),
    ("chunk-type-parameter", _chunk_post(content_type=OCTET + "; x=y"), "920420"),
    ("elsewhere", _chunk_post(uri="/carlos/provider/x?operation=chunk"), "920420"),
    ("other-operation", _chunk_post(uri="/carlos/form/cdsUpload?operation=begin"), "920420"),
    ("no-operation", _chunk_post(uri="/carlos/form/cdsUpload"), "920420"),
    ("two-operations", _chunk_post(uri=CHUNK + "&operation=chunk"), "920420"),
    ("two-operations-case", _chunk_post(uri=CHUNK + "&OPERATION=finish"), "920420"),
    ("put", _chunk_post(method="PUT"), "920420"),
    ("get", _chunk_post(method="GET"), "920420"),
    ("path-parameter", _chunk_post(uri=CHUNK.replace("cdsUpload", "cdsUpload;x=1")), "920420"),
    ("session-in-path", _chunk_post(uri=CHUNK.replace("/form", ";jsessionid=1/form")), "920420"),
    ("encoded-path", _chunk_post(uri=CHUNK.replace("cdsUpload", "cds%55pload")), "920420"),
    ("encoded-operation", _chunk_post(uri=CHUNK.replace("=chunk", "=ch%75nk")), "920420"),
    ("route-case", _chunk_post(uri=CHUNK.replace("cdsUpload", "CDSUPLOAD")), "920420"),
    ("route-suffix", _chunk_post(uri=CHUNK.replace("cdsUpload", "cdsUploadX")), "920420"),
    ("double-slash", _chunk_post(uri="/" + CHUNK), "920420"),
    # the size guards: 16 MiB is the Java upload service's own maximum
    ("chunk-at-cap", _chunk_post(body=CAP), ADMITTED),
    ("chunk-over-cap", _chunk_post(body=CAP + 1), "413"),
    ("chunked-at-cap", _chunk_post(body=CAP, chunked=True), ADMITTED),
    ("chunked-over-cap", _chunk_post(body=CAP + 1, chunked=True), "413"),
    # a scanned document (multipart file part) is not held to the chunk cap
    (
        "document-upload",
        _chunk_post(uri="/carlos/x", content_type=MULTIPART, body=CAP + 1),
        ADMITTED,
    ),
]


@pytest.mark.parametrize("case,expected", [c[1:] for c in CDS_CASES], ids=[c[0] for c in CDS_CASES])
def test_cds_chunk_octet_stream_exception_is_exactly_scoped(case: dict, expected: str) -> None:
    assert _waf_outcome(case["uri"], case["method"], case["headers"], case["body"]) == expected


def test_cds_chunk_exception_with_two_content_types_is_refused() -> None:
    headers = [("Content-Type", OCTET), ("Content-Type", OCTET)]
    assert _waf_outcome(CHUNK, "POST", headers, 4) == "920420"


def test_cds_chunk_exception_is_debians_rule() -> None:
    chains = _rule_chains(BEFORE_CRS)
    head, *links = _chain(chains, "10131")
    # Debian crs-overrides.conf, ids 10131-10133, selector for selector.
    assert [_selector(r) for r in [head, *links]] == [
        "REQUEST_FILENAME @streq /carlos/form/cdsUpload",
        "REQUEST_URI_RAW @rx ^/carlos/form/cdsUpload(?:[;?]|$)",
        "REQUEST_URI_RAW !@rx [;%]",
        "REQUEST_METHOD @streq POST",
        "&ARGS_GET:operation @eq 1",
        "ARGS_GET:operation @streq chunk",
        "&REQUEST_HEADERS:Content-Type @eq 1",
        "REQUEST_HEADERS:Content-Type @streq application/octet-stream",
    ]
    assert head.action("phase") == ["1"]
    assert {"pass", "nolog"} <= set(head.flags)
    assert "deny" not in head.flags
    # Transaction-scoped: the flag and the widened list live in TX only.
    setvars = links[-1].action("setvar")
    assert "tx.carlos_cds_binary_chunk=1" in setvars
    widened = [s for s in setvars if s.startswith("tx.allowed_request_content_type=")]
    # Appended to the list 900220 set from the pod spec, never restated.
    assert widened == [
        "tx.allowed_request_content_type="
        "%{tx.allowed_request_content_type} |application/octet-stream|"
    ]
    for rule_id, phase, size_selector in (
        ("10132", "1", f"REQUEST_HEADERS:Content-Length @gt {CAP}"),
        ("10133", "2", f"REQUEST_BODY @gt {CAP}"),
    ):
        guard = _chain(chains, rule_id)
        assert [_selector(r) for r in guard] == ["TX:carlos_cds_binary_chunk @eq 1", size_selector]
        assert guard[0].action("phase") == [phase]
        assert "deny" in guard[0].flags and guard[0].action("status") == ["413"]
    assert _chain(chains, "10133")[1].action("t") == ["none", "length"]


def test_before_crs_file_removes_no_crs_rule() -> None:
    # The CDS exception widens one transaction's content-type list; the
    # CSRF-TOKEN gate takes one argument out of two tag groups for one
    # transaction. Neither may switch a CRS rule off: 920420 and every other
    # rule and target stay inspected.
    code = " ".join(
        line
        for line in BEFORE_CRS.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    )
    assert "SecRuleRemove" not in code
    assert "SecRuleUpdateTarget" not in code
    ctls = [
        ctl for chain in _rule_chains(BEFORE_CRS) for rule in chain for ctl in rule.action("ctl")
    ]
    assert sorted(ctls) == [
        "ruleRemoveTargetByTag=attack-sqli;ARGS:CSRF-TOKEN",
        "ruleRemoveTargetByTag=attack-xss;ARGS:CSRF-TOKEN",
    ]
    # The global list stays without it.
    assert "application/octet-stream" not in _pod_env("ALLOWED_REQUEST_CONTENT_TYPE")


def test_local_rule_ids_are_unique_and_in_the_local_range() -> None:
    ids: List[int] = []
    for path in (BEFORE_CRS, EXCLUSIONS):
        ids += [int(i) for i in re.findall(r"\bid:'?(\d+)", path.read_text(encoding="utf-8"))]
    assert len(ids) == len(set(ids)), ids
    # 1-99,999 is reserved for local rules: the image's own modsecurity.conf
    # uses 200000-200007 and the CRS owns 900,000-999,999.
    assert all(1 <= i <= 99_999 for i in ids), ids


def test_crs_rule_files_are_mounted_where_the_crs_loads_them() -> None:
    # The image includes /opt/owasp-crs/rules/*.conf after crs-setup.conf, in
    # name order: REQUEST-900 runs before REQUEST-901-INITIALIZATION and
    # 920420, RESPONSE-999 after every CRS rule is defined.
    pod = WAF_POD.read_text(encoding="utf-8")
    for name in (BEFORE_CRS.name, EXCLUSIONS.name):
        assert re.search(
            rf"mountPath: /opt/owasp-crs/rules/{re.escape(name)}\n"
            rf"\s+subPath: {re.escape(name)}\n\s+readOnly: true",
            pod,
        ), name
    assert sorted([BEFORE_CRS.name, "REQUEST-901-INITIALIZATION.conf"])[0] == BEFORE_CRS.name
    tasks = INSTANCE_TASKS.read_text(encoding="utf-8")
    # installed AND drift-checked
    assert len(re.findall(rf"(?m)^\s+- waf/{re.escape(BEFORE_CRS.name)}$", tasks)) == 2


# --- the CSRFGuard token: exempt per request, only in the token's own shape ---------
# CSRFGuard 4.5 (org.owasp.csrfguard.util.RandomGenerator) draws TokenLength
# characters from A-Z and 0-9 and puts a '-' after every fourth one, so the
# CARLOS token (TokenLength=32) is eight groups of four. The real-engine run
# that pinned this: at paranoia 4 every such token trips 942431/942432 (the
# dashes count as "restricted SQL characters"), which is why the exclusion
# exists at all; a value of any other shape is inspected like any argument.
_TOKEN_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
TOKEN_EXEMPT = {
    ("attack-sqli", "ARGS:CSRF-TOKEN"),
    ("attack-xss", "ARGS:CSRF-TOKEN"),
}
INSPECTED: set = set()


def _token_shaped(length: int) -> str:
    """A value with CSRFGuard's token shape: `length` characters, dashed by fours."""
    chars = "".join(_TOKEN_ALPHABET[(i * 7) % len(_TOKEN_ALPHABET)] for i in range(length))
    return "-".join(chars[i : i + 4] for i in range(0, length, 4))


def _token_exemptions(form: List[Tuple[str, str]], query: str = "", method: str = "POST") -> set:
    """The (tag, target) pairs REQUEST-900 takes out of inspection for one request."""
    uri = "/carlos/provider/x" + (f"?{query}" if query else "")
    headers = [("Content-Type", "application/x-www-form-urlencoded")]
    request = Request(uri, method, headers, 0, form=form)
    for chain in _rule_chains(BEFORE_CRS):
        if chain[0].directive == "SecRule" and chain[0].action("phase") == ["2"]:
            assert _apply(chain, request) is None, "a phase-2 rule refused an ordinary request"
    exempt = set()
    for ctl in request.ctl:
        action, _, spec = ctl.partition("=")
        assert action == "ruleRemoveTargetByTag", ctl
        tag, _, target = spec.partition(";")
        exempt.add((tag, target))
    return exempt


def _named(value: str) -> List[Tuple[str, str]]:
    return [("CSRF-TOKEN", value), ("note", "hello")]


SQLI = "1' OR '1'='1' --"
XSS = "<script>alert(1)</script>"
TOKEN_CASES = [
    ("csrfguard-token", _named(_token_shaped(32)), TOKEN_EXEMPT),
    # Only the WAR's TokenLength: no other length is a token it issued
    ("one-character-short", _named(_token_shaped(31)), INSPECTED),
    ("one-character-long", _named(_token_shaped(33)), INSPECTED),
    ("one-group-short", _named(_token_shaped(28)), INSPECTED),
    ("one-group-long", _named(_token_shaped(36)), INSPECTED),
    ("one-group", _named(_token_shaped(4)), INSPECTED),
    ("sqli", _named(SQLI), INSPECTED),
    ("xss", _named(XSS), INSPECTED),
    ("lowercase", _named(_token_shaped(32).lower()), INSPECTED),
    # libmodsecurity's MULTILINE: ^...$ would accept the token's own line
    ("token-then-newline-payload", _named(_token_shaped(32) + "\n" + XSS), INSPECTED),
    ("payload-then-newline-token", _named(SQLI + "\n" + _token_shaped(32)), INSPECTED),
    ("token-then-crlf-payload", _named(_token_shaped(32) + "\r\n" + XSS), INSPECTED),
    ("trailing-newline", _named(_token_shaped(32) + "\n"), INSPECTED),
    ("trailing-space", _named(_token_shaped(32) + " "), INSPECTED),
    ("double-dash", _named(_token_shaped(4) + "--" + _token_shaped(4)), INSPECTED),
    ("leading-dash", _named("-" + _token_shaped(8)), INSPECTED),
    ("trailing-dash", _named(_token_shaped(8) + "-"), INSPECTED),
    ("five-character-group", _named(_token_shaped(5).replace("-", "")), INSPECTED),
    ("empty", _named(""), INSPECTED),
    ("second-value-is-a-payload", _named(_token_shaped(32)) + [("CSRF-TOKEN", XSS)], INSPECTED),
    # ModSecurity matches collection keys case-insensitively
    ("payload-under-lowercase-name", _named(_token_shaped(32)) + [("csrf-token", XSS)], INSPECTED),
    ("no-token", [("note", "hello")], INSPECTED),
]


@pytest.mark.parametrize(
    "form,expected", [c[1:] for c in TOKEN_CASES], ids=[c[0] for c in TOKEN_CASES]
)
def test_csrf_token_is_exempt_only_in_the_token_shape(form: list, expected: set) -> None:
    assert _token_exemptions(form) == expected


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_csrf_token_gate_reads_the_query_string_too(method: str) -> None:
    # CSRFGuard validates only POST/PUT/DELETE/PATCH, and never /ws/*, /login,
    # /index or /logout, so the gate cannot lean on it: it reads the value
    # wherever the argument arrives, on every route and method.
    assert _token_exemptions([], f"CSRF-TOKEN={_token_shaped(32)}", method) == TOKEN_EXEMPT
    assert _token_exemptions([], f"CSRF-TOKEN={XSS}", method) == INSPECTED
    assert _token_exemptions(_named(_token_shaped(32)), f"CSRF-TOKEN={XSS}", method) == INSPECTED


def test_csrf_token_gate_rules() -> None:
    chains = _rule_chains(BEFORE_CRS)
    (shape,) = _chain(chains, "10150")
    assert _selector(shape) == r"ARGS:CSRF-TOKEN !@rx \A(?:[A-Z0-9]{4}-){7}[A-Z0-9]{4}\z"
    assert shape.action("setvar") == ["tx.carlos_csrf_token_unexpected=1"]
    head, link = _chain(chains, "10151")
    assert [_selector(r) for r in (head, link)] == [
        "&ARGS:CSRF-TOKEN @gt 0",
        "&TX:carlos_csrf_token_unexpected @eq 0",
    ]
    for rule in (shape, head):
        # phase 2: the body's arguments exist; before every CRS phase-2 rule
        assert rule.action("phase") == ["2"]
        assert {"pass", "nolog"} <= set(rule.flags)
        assert "deny" not in rule.flags


# --- upstream keepalive, PHI temp-file custody, static GZIP & caching ----------
HEADERS = WAF / "nginx-headers.conf"


def _parse_headers_map(variable_name: str) -> Tuple[bool, str, List[Tuple[str, str]]]:
    parsed = _parse(HEADERS.read_text(encoding="utf-8"))
    maps = [
        d for d in parsed.find("map")
        if len(d.args) == 2 and d.args[1] == variable_name
    ]
    assert len(maps) == 1, f"expected one map for {variable_name}, found {len(maps)}"
    has_volatile = False
    default_value: Optional[str] = None
    entries: List[Tuple[str, str]] = []
    for entry in maps[0].block or []:
        if entry.name == "volatile" and not entry.args:
            has_volatile = True
        elif entry.name == "default" and len(entry.args) == 1:
            default_value = entry.args[0]
        else:
            assert len(entry.args) == 1, (entry.name, entry.args)
            entries.append((entry.name, entry.args[0]))
    assert default_value is not None, f"map for {variable_name} lacks default"
    return has_volatile, default_value, entries


def _eval_headers_map(variable_name: str, key: str) -> str:
    _, default_value, entries = _parse_headers_map(variable_name)
    for pattern, value in entries:
        if pattern.startswith("~*"):
            if re.search(pattern[2:], key, re.IGNORECASE):
                return value
        elif pattern.startswith("~"):
            if re.search(pattern[1:], key):
                return value
        elif pattern == key:
            return value
    return default_value


def _cache_headers(method: str, status: str, uri: str, arg_v: str = "", build: Optional[str] = None) -> Tuple[str, str]:
    if build is None:
        build = "current" if re.fullmatch(r"[0-9a-f]{10}", arg_v) else ""
    cc = _eval_headers_map("$carlos_cache_control", f"{method}:{status}:{build}:{uri}:{arg_v}")
    pragma = _eval_headers_map("$carlos_pragma", cc)
    return cc, pragma


def test_upstream_keepalive_and_phi_custody_directives(conf: Directive) -> None:
    # Both BACKEND (custom-template upgrade compatibility) and BACKEND_UPSTREAM must be set.
    assert _pod_env("BACKEND") == "https://{{ carlos_app_pod }}:8443"
    assert _pod_env("BACKEND_UPSTREAM") == "{{ carlos_app_pod }}:8443"

    upstreams = [d for d in conf.find("upstream") if d.args == ["carlos_backend"]]
    assert len(upstreams) == 1
    assert [d.args for d in upstreams[0].find("server")] == [["${BACKEND_UPSTREAM}"]]
    assert [d.args for d in upstreams[0].find("keepalive")] == [["32"]]

    conn_maps = [d for d in conf.find("map") if d.args == ["$http_upgrade", "$connection_upgrade"]]
    assert len(conn_maps) == 1
    conn_entries = {e.name: e.args for e in conn_maps[0].block or []}
    assert conn_entries == {"default": ["upgrade"], "": [""]}

    door = _front_door(conf)
    assert [d.args for d in door.find("gzip")] == [["off"]]
    assert [d.args for d in door.find("proxy_max_temp_file_size")] == [["0"]]
    hidden = {d.args[0] for d in door.find("proxy_hide_header")}
    assert {"Cache-Control", "Pragma", "X-Carlos-Asset-Build"} <= hidden
    for loc in door.find("location"):
        for pp in loc.find("proxy_pass"):
            assert pp.args == ["https://carlos_backend"]


def test_static_gzip_location_order_and_uncompressed_error_handlers(conf: Directive) -> None:
    door = _front_door(conf)
    locations = door.find("location")
    gzip_indices = [i for i, loc in enumerate(locations) if [d.args for d in loc.find("gzip")] == [["on"]]]
    assert len(gzip_indices) == 1
    gzip_idx = gzip_indices[0]
    gzip_loc = locations[gzip_idx]
    assert gzip_loc.args[0] == "~"

    # Strictly after every refusal and every rate-limited location, and before `location /`.
    for i, loc in enumerate(locations):
        if loc.find("limit_req") or loc.find("limit_conn") or (loc.find("return") and not loc.args[0].startswith("@")):
            assert i < gzip_idx, f"location {loc.args} must precede static gzip regex"
    root_idx = next(i for i, loc in enumerate(locations) if loc.args == ["/"])
    assert gzip_idx < root_idx

    assert [d.args for d in gzip_loc.find("gzip_proxied")] == [["any"]]
    assert [d.args for d in gzip_loc.find("gzip_comp_level")] == [["6"]]
    assert [d.args for d in gzip_loc.find("gzip_min_length")] == [["1024"]]
    assert [d.args for d in gzip_loc.find("gzip_vary")] == [["on"]]
    assert set(gzip_loc.find("gzip_types")[0].args) == {
        "application/javascript", "text/javascript", "application/x-javascript", "text/css",
    }
    assert [d.args for d in gzip_loc.find("proxy_intercept_errors")] == [["on"]]
    assert [d.args for d in gzip_loc.find("error_page")] == [
        ["403", "=", "@carlos_static_403"],
        ["404", "=", "@carlos_static_404"],
    ]

    named = {loc.args[0]: loc for loc in locations if len(loc.args) == 1 and loc.args[0].startswith("@")}
    for code, handler_name in (("403", "@carlos_static_403"), ("404", "@carlos_static_404")):
        assert handler_name in named
        handler = named[handler_name]
        assert [d.args for d in handler.find("gzip")] == [["off"]]
        assert [d.args for d in handler.find("default_type")] == [["text/plain"]]
        assert [t.block for t in handler.find("types")] == [[]]
        assert handler.find("add_header") == []
        assert handler.find("proxy_set_header") == []
        assert [d.args[0] for d in handler.find("return")] == [code]


def test_static_gzip_matches_only_vetted_static_js_and_css(conf: Directive) -> None:
    door = _front_door(conf)
    gzip_loc = next(loc for loc in door.find("location") if [d.args for d in loc.find("gzip")] == [["on"]])
    pattern = gzip_loc.args[1]

    for path in (
        "/carlos/library/fullcalendar/7.2.0/fullcalendar.global.js",
        "/carlos/library/bootstrap/5.3.8/css/bootstrap.min.css",
        "/carlos/library/DataTables/DataTables-1.13.11/js/jquery.dataTables.min.js",
        "/carlos/library/jquery/jquery-3.7.1.min.js",
        "/carlos/library/jquery/jquery-ui-1.14.2.min.css",
        "/carlos/library/flatpickr/flatpickr.min.js",
        "/carlos/js/newEncounterLayout.js",
        "/carlos/js/encounterLayout.js",
        "/carlos/css/encounterStyles.css",
        "/carlos/share/javascript/mainMenu.js",
        "/carlos/share/css/global.css",
        "/carlos/share/calendar/calendar.js",
    ):
        assert re.search(pattern, path), f"expected gzip match for {path}"

    for path in (
        "/carlos/provider/providercontrol",
        "/carlos/js/checkPassword.js.jsp",
        "/carlos/js/newCaseManagementView.js.jsp",
        "/carlos/js/validation_example.html",
        "/carlos/css/evil;x=1.css",
        "/carlos/images/carlos-logo.png",
        "/carlos/webfonts/fa-solid-900.woff2",
        "/carlos/login",
        "/carlos/ws/LoginService",
    ):
        assert not re.search(pattern, path), f"must not gzip {path}"


def test_nginx_headers_declares_volatile_fail_closed_cache_maps() -> None:
    parsed = _parse(HEADERS.read_text(encoding="utf-8"))
    add_headers = {d.args[0]: d.args[1:] for d in parsed.find("add_header")}
    assert add_headers["Cache-Control"] == ["$carlos_cache_control", "always"]
    assert add_headers["Pragma"] == ["$carlos_pragma", "always"]

    cc_volatile, _, _ = _parse_headers_map("$carlos_cache_control")
    pragma_volatile, _, _ = _parse_headers_map("$carlos_pragma")
    assert cc_volatile and pragma_volatile

    immutable = ("private, max-age=31536000, immutable", "")
    day_private = ("private, max-age=86400", "")
    no_store = ("no-store", "no-cache")

    for method in ("GET", "HEAD"):
        for status in ("200", "304"):
            assert _cache_headers(method, status, "/carlos/library/bootstrap/5.3.8/css/bootstrap.min.css") == immutable
            assert _cache_headers(method, status, "/carlos/library/DataTables/DataTables-1.13.11/js/jquery.dataTables.min.js") == immutable
            assert _cache_headers(method, status, "/carlos/library/jquery/jquery-3.7.1.min.js") == immutable
            assert _cache_headers(method, status, "/carlos/library/jquery/jquery-ui-1.14.2.min.css") == immutable
            assert _cache_headers(method, status, "/carlos/js/newEncounterLayout.js", "a1b2c3d4e5", "current") == immutable
            assert _cache_headers(method, status, "/carlos/css/encounterStyles.css", "0123456789", "current") == immutable
            assert _cache_headers(method, status, "/carlos/library/flatpickr/flatpickr.min.js") == day_private
            assert _cache_headers(method, status, "/carlos/images/carlos-logo.png") == day_private
            assert _cache_headers(method, status, "/carlos/share/css/global.css") == day_private
            assert _cache_headers(method, status, "/carlos/share/calendar/calendar.js") == day_private
            assert _cache_headers(method, status, "/carlos/webfonts/fa-solid-900.woff2") == day_private

    # Non-200/304, mutating methods, wrong build marker, unversioned JS/jQuery/DataTables, JSPs, dynamic routes -> no-store.
    assert _cache_headers("GET", "302", "/carlos/library/jquery/jquery-3.7.1.min.js") == no_store
    assert _cache_headers("POST", "200", "/carlos/library/jquery/jquery-3.7.1.min.js") == no_store
    assert _cache_headers("GET", "200", "/carlos/js/newEncounterLayout.js", "a1b2c3d4e5", "") == no_store
    assert _cache_headers("GET", "200", "/carlos/js/newEncounterLayout.js", "a1b2c3d4e5", "previous") == no_store
    assert _cache_headers("GET", "200", "/carlos/js/newEncounterLayout.js", "") == no_store
    assert _cache_headers("GET", "200", "/carlos/js/newCaseManagementView.js.jsp", "a1b2c3d4e5", "current") == no_store
    assert _cache_headers("GET", "200", "/carlos/library/jquery/jquery-compat.js") == no_store
    assert _cache_headers("GET", "200", "/carlos/library/DataTables/i18n/fr.json") == no_store
    assert _cache_headers("GET", "200", "/carlos/provider/providercontrol") == no_store

