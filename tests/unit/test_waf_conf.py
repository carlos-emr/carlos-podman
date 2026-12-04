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
  rejectSuspiciousURIs on every Tomcat connector, the CRS exclusions and the
  request body/content-type settings.

The behaviour itself was checked against the pinned image (nginx -t plus live
requests) when these files were written; these tests keep the files from
drifting away from that.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pytest

ROOT = Path(__file__).resolve().parents[2]
WAF = ROOT / "conf" / "waf"
TEMPLATE = WAF / "default.conf.template"
LIMITS = WAF / "nginx-limits.conf"
EXCLUSIONS = WAF / "RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf"
SERVER_XML = ROOT / "conf" / "tomcat" / "server.xml"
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


# Quoted strings, then words (which may embed the entrypoint's ${NAME}
# placeholders, braces and all), then the structural characters.
_TOKEN = re.compile(
    r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\''
    r"|(?:\$\{[A-Za-z0-9_]+\}|[^\s{};\"'])+"
    r"|[{};]"
)


def _tokens(text: str) -> List[str]:
    out = []
    # As the image's PROXY_SSL=on step does (sed over the rendered file).
    text = re.sub(
        r"(?m)^([ \t]*)PROXY_SSL_CONFIG[ \t]*$", r"\1include includes/proxy_backend_ssl.conf;", text
    )
    for line in text.splitlines():
        # Comments run to end of line; no '#' appears inside a quoted string
        # in these files (asserted by the parse round-trip below).
        stripped = re.sub(r"(^|\s)#.*$", "", line)
        out.extend(_TOKEN.findall(stripped))
    return out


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
        "/lab/CMLlabUpload=30/60,/lab/newLabUpload=30/60,/ws/=1200/60"
    )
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


def test_every_tomcat_connector_rejects_suspicious_uris() -> None:
    connectors = list(ET.parse(SERVER_XML).getroot().iter("Connector"))  # noqa: S314 — repo file
    assert len(connectors) >= 2
    for c in connectors:
        assert c.get("rejectSuspiciousURIs") == "true", c.get("port")
        assert c.get("relaxedPathChars") is None, c.get("port")
        assert c.get("relaxedQueryChars") is None, c.get("port")


def test_crs_exclusions_are_the_anchored_debian_ones() -> None:
    rules = [
        line.split()
        for line in EXCLUSIONS.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    for tag in ('"attack-sqli"', '"attack-xss"'):
        assert ["SecRuleUpdateTargetByTag", tag, '"!ARGS:CSRF-TOKEN"'] in rules
        assert ["SecRuleUpdateTargetByTag", tag, '"!REQUEST_COOKIES:/^JSESSIONID$/"'] in rules
    code = " ".join(" ".join(r) for r in rules)
    # CSRFGuard's session key never appears in a request, and an unanchored
    # cookie name would blind the groups to any cookie CONTAINING it.
    assert "OWASP_CSRFTOKEN" not in code
    assert "/JSESSIONID/" not in code
