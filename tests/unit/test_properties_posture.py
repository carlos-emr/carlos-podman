# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""The upgrade advisory's reader for an installed carlos.properties.

The role's filter plugin (ansible/roles/carlos_podman/filter_plugins/
carlos_properties.py) must read the operator-owned file the way CARLOS does:
java.util.Properties.load for the syntax (any of `=`, `:` or whitespace as the
separator, comments, continuation lines, escapes, the last duplicate wins),
then the rules CARLOS applies to the three keys the advisory checks
(RateLimitFilter and LoginCheckLogin in carlos-emr/carlos).
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType
from typing import Dict

import pytest

ROOT = Path(__file__).resolve().parents[2]
PLUGIN = ROOT / "ansible" / "roles" / "carlos_podman" / "filter_plugins" / "carlos_properties.py"


def _load_plugin() -> ModuleType:
    spec = importlib.util.spec_from_file_location("carlos_properties_plugin", PLUGIN)
    assert spec and spec.loader, PLUGIN
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def plugin() -> ModuleType:
    return _load_plugin()


# --- java.util.Properties.load syntax ---------------------------------------------
LOAD_CASES = [
    ("equals", "a=b", {"a": "b"}),
    ("colon", "a:b", {"a": "b"}),
    ("spaced-equals", "a = b", {"a": "b"}),
    ("spaced-colon", "a : b", {"a": "b"}),
    ("space-separator", "a b", {"a": "b"}),
    ("tab-separator", "a\tb", {"a": "b"}),
    ("formfeed-separator", "a\fb", {"a": "b"}),
    ("whitespace-then-equals", "a   =   b", {"a": "b"}),
    ("only-one-separator", "a = = b", {"a": "= b"}),
    ("indented-key", "  \ta=b", {"a": "b"}),
    ("trailing-space-kept", "a=b  ", {"a": "b  "}),
    ("bare-key", "a", {"a": ""}),
    ("empty-value", "a=", {"a": ""}),
    ("hash-comment", "#a=b", {}),
    ("bang-comment", "!a=b", {}),
    ("indented-comment", "   # a=b", {}),
    ("blank-lines", "\n  \n\t\na=b\n", {"a": "b"}),
    ("continuation", "a=b\\\n   c", {"a": "bc"}),
    ("continuation-is-not-a-key", "a=x \\\n  b=c", {"a": "x b=c"}),
    ("even-backslashes-do-not-continue", "a=b\\\\\nc=d", {"a": "b\\", "c": "d"}),
    ("comment-is-never-continued", "#x \\\na=b", {"a": "b"}),
    ("continued-hash-is-content", "a=x\\\n#b", {"a": "x#b"}),
    ("backslash-at-eof", "a=b\\", {"a": "b"}),
    ("unicode-escape", "a=tr\\u0075e", {"a": "true"}),
    ("other-escape-drops-backslash", "a=\\on", {"a": "on"}),
    ("named-escapes", "a=\\t\\n\\r\\f", {"a": "\t\n\r\f"}),
    ("escaped-separator-in-key", "a\\=b=c", {"a=b": "c"}),
    ("escaped-space-in-key", "a\\ b c", {"a b": "c"}),
    ("cr-lf-and-cr", "a=1\r\nb=2\rc=3", {"a": "1", "b": "2", "c": "3"}),
    ("last-duplicate-wins", "a=1\na=2", {"a": "2"}),
]


@pytest.mark.parametrize(
    "text,expected", [c[1:] for c in LOAD_CASES], ids=[c[0] for c in LOAD_CASES]
)
def test_load_reads_the_text_as_java_properties_does(
    plugin: ModuleType, text: str, expected: Dict[str, str]
) -> None:
    assert plugin.load_properties(text) == expected


# --- what CARLOS makes of the three keys -------------------------------------------
def _posture(plugin: ModuleType, text: str) -> Dict[str, bool]:
    return plugin.rate_limit_posture(text)


def test_a_missing_key_takes_the_wars_default(plugin: ModuleType) -> None:
    # The file overrides the WAR's carlos.properties: enabled, enforce, no prefix.
    assert _posture(plugin, "") == {
        "rate_limit_enabled": True,
        "rate_limit_enforcing": True,
        "login_local_ip_set": False,
    }


# CarlosProperties.isPropertyActive: trim, lower-case, then true/yes/on.
@pytest.mark.parametrize(
    "value,enabled",
    [
        ("true", True),
        ("TRUE", True),
        (" Yes ", True),
        ("on", True),
        ("On\t", True),
        ("\\u0000true", True),  # String.trim strips every char <= U+0020
        ("false", False),
        ("FALSE", False),
        ("False", False),
        ("no", False),
        ("off", False),
        ("0", False),
        ("", False),
        ("enabled", False),
        ("truthy", False),
    ],
)
def test_limiter_is_on_only_for_true_yes_or_on(
    plugin: ModuleType, value: str, enabled: bool
) -> None:
    for sep in ("=", " : ", " ", "\t"):
        text = f"WAF_RATE_LIMIT_ENABLED{sep}{value}"
        assert _posture(plugin, text)["rate_limit_enabled"] is enabled, repr(text)


# RateLimitFilter: enforce, in any case, after trim; anything else is detect.
@pytest.mark.parametrize(
    "value,enforcing",
    [
        ("enforce", True),
        ("ENFORCE", True),
        (" Enforce ", True),
        ("detect", False),
        ("Detect", False),
        ("", False),
        ("enforcing", False),
        ("block", False),
    ],
)
def test_mode_enforces_only_for_enforce(plugin: ModuleType, value: str, enforcing: bool) -> None:
    for sep in ("=", ":", " "):
        text = f"WAF_RATE_LIMIT_MODE{sep}{value}"
        assert _posture(plugin, text)["rate_limit_enforcing"] is enforcing, repr(text)


# LoginCheckLogin.ipFound: split on commas, trim, any non-empty prefix counts.
@pytest.mark.parametrize(
    "line,is_set",
    [
        ("login_local_ip=", False),
        ("login_local_ip", False),
        ("login_local_ip = , ", False),
        ("login_local_ip=192.168", True),
        ("login_local_ip 192.168", True),
        ("login_local_ip\t10", True),
        ("login_local_ip : ,10.0", True),
        ("  login_local_ip=192.168", True),
        ("# login_local_ip=192.168", False),
        ("note=x \\\n  login_local_ip=192.168", False),
    ],
)
def test_login_local_ip_counts_only_a_real_prefix(
    plugin: ModuleType, line: str, is_set: bool
) -> None:
    assert _posture(plugin, line)["login_local_ip_set"] is is_set


def test_the_last_duplicate_decides(plugin: ModuleType) -> None:
    text = "WAF_RATE_LIMIT_ENABLED=false\nWAF_RATE_LIMIT_ENABLED = On\n"
    assert _posture(plugin, text)["rate_limit_enabled"] is True
    text = "WAF_RATE_LIMIT_MODE=enforce\nWAF_RATE_LIMIT_MODE detect\n"
    assert _posture(plugin, text)["rate_limit_enforcing"] is False


def test_the_filter_exposes_the_posture_and_nothing_that_returns_file_text(
    plugin: ModuleType,
) -> None:
    # The file holds the database password: only booleans may leave the plugin.
    filters = plugin.FilterModule().filters()
    assert set(filters) == {"carlos_properties_posture"}
    posture = filters["carlos_properties_posture"]("db_name=canary-value\nlogin_local_ip=10")
    assert all(isinstance(v, bool) for v in posture.values())
