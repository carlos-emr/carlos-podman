#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
set -eu
umask 077
prefix=$(cat /run/renderer/prefix)
case "$prefix" in ''|*[!a-f0-9]*) exit 1 ;; esac
[ "${#prefix}" -eq 64 ]
# ChromeDriver accepts only local connections by default.
exec /opt/chromium/chromedriver --port=9515 --url-base="$prefix" --log-level=WARNING
