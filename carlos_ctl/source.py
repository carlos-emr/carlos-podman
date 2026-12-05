# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
"""Source selection for the two built apps (CARLOS and DrugRef): which
version builds, and from which artifact.

THE CONTRACT (README "Choosing the CARLOS and DrugRef versions") — identical
for both apps, each governed by its own key prefix (CARLOS_* / DRUGREF_*)
and its own pin:

- <APP>_REF=auto (the default) resolves per policy — the newest
  NON-prerelease GitHub release of the app's repo by publish time, else the
  newest prerelease, else the HEAD of <APP>_SOURCE_BRANCH (`main` for
  carlos-emr/carlos, its stable/release branch; `main` for
  carlos-emr/drugref2026, its default and only long-lived branch) — and
  then PINS the answer in
  $EMR_HOME/build/ (.source-pin for CARLOS, .source-pin.drugref for
  DrugRef). Every later build reads the pin with ZERO network calls: the
  deployed version never drifts because upstream published something, only
  because an operator ran `carlos-ctl source update` (or `set`/`clear`).
- Any other <APP>_REF value is a MANUAL pin with exactly the historical
  semantics: no API call, no pin file, source compile of that ref — a
  branch name like `develop`/`main`, a tag, or a 40-hex SHA (unless
  <APP>_ARTIFACT=war plus explicit <APP>_WAR_URL/<APP>_WAR_SHA256).
- <APP>_ARTIFACT=auto prefers a release's published WAR asset
  (sha256-verified in-image) and falls back to compiling that release's
  source; `war`/`source` force one side. The choice made under `auto` is
  persisted in the pin. WAR asset naming differs per repo: CARLOS releases
  ship `carlos-<tag>.war`, DrugRef releases `drugref2-<tag>.war` (up to
  v1.0.0rc2, a fixed-name `drugref2.war`) — each app lists its accepted
  names.
- <APP>_ARTIFACT=image (OPT-IN only — auto never selects it) skips the
  local build entirely: the pinned release's PREBUILT image (published by
  carlos-podman's publish-images workflow to <APP>_IMAGE_REPO) is pulled by
  its manifest-list DIGEST, resolved from the registry at pin time and
  recorded in the pin — the tag is for humans, the digest is the trust
  anchor, exactly like every third-party repo:tag@sha256: pin in this repo.
  Images hang off releases only (no branch/bare-sha image pins); a manual
  <APP>_REF needs an explicit <APP>_IMAGE_DIGEST (the air-gap channel).

Pins record the release tag AND its commit SHA: tags are mutable refs, so
nothing downstream trusts one — source builds fetch archive/<sha>.tar.gz
(immutable) and WAR builds verify the pinned sha256. The pin files sit next
to .build-mode (the established CLI marker-file pattern); carlos-app.env
stays Ansible-rendered/operator-owned and is never written by the CLI.

All GitHub API traffic goes through Runner+curl (like every external probe
in this tree) so both test suites stub it at the one boundary; unauth API
quota is 60 req/h, which only `update`/`set`/the first resolve ever touch
(a handful of calls each — pinned builds are offline).
"""

from __future__ import annotations

import dataclasses
import json
import re
import time
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import quote

from .runner import Runner
from .util import CtlError, atomic_write, log, warn

_SHA40 = re.compile(r"^[0-9a-f]{40}$")
_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_IMAGE_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")

_USAGE = (
    "usage: carlos-ctl source [show]\n"
    "       carlos-ctl source update\n"
    "       carlos-ctl source set [--drugref] <release-tag|branch|40-hex-sha> "
    "[--artifact war|source|image]\n"
    "       carlos-ctl source clear"
)


@dataclasses.dataclass(frozen=True)
class AppSource:
    """One built app's selection surface: its repo, the env-key prefix its
    knobs live under, its pin file, and the WAR asset names its release
    workflow publishes ({tag} is substituted; first present asset wins)."""

    label: str        # display name ("CARLOS" / "DrugRef")
    repo: str         # GitHub owner/name — must match the Containerfile ADD URL
    prefix: str       # env keys: <prefix>_REF/_ARTIFACT/_SOURCE_BRANCH/_WAR_URL/_WAR_SHA256
    pin_file: str     # marker filename under $EMR_HOME/build/
    war_names: Tuple[str, ...]


CARLOS = AppSource(
    label="CARLOS",
    repo="carlos-emr/carlos",
    prefix="CARLOS",
    pin_file=".source-pin",
    war_names=("carlos-{tag}.war",),
)
# DrugRef releases from 1.0.0 upload drugref2-<tag>.war. v1.0.0rc2 uploaded
# the WAR under its fixed build name, drugref2.war, which stays accepted so
# that release still deploys its WAR rather than compiling its source.
DRUGREF = AppSource(
    label="DrugRef",
    repo="carlos-emr/drugref2026",
    prefix="DRUGREF",
    pin_file=".source-pin.drugref",
    war_names=("drugref2-{tag}.war", "drugref2.war"),
)
APPS: Tuple[AppSource, ...] = (CARLOS, DRUGREF)


@dataclasses.dataclass
class SourcePin:
    """One resolved source selection. `ref` is what <APP>_REF becomes for a
    source build (always a 40-hex commit SHA for policy-resolved pins);
    `tag`/`branch` carry display/asset identity; `artifact` says whether the
    build downloads the published WAR or compiles the source tarball."""

    ref: str
    kind: str            # "release" | "prerelease" | "branch" | "manual"
    tag: str = ""        # release tag ("" for branch/manual pins)
    branch: str = ""     # branch name ("" unless kind == "branch")
    commit: str = ""     # 40-hex sha when known
    artifact: str = "source"   # "war" | "source" | "image"
    war_url: str = ""
    war_sha256: str = ""
    # Prebuilt-image pins (artifact == "image"): the tag the digest was
    # discovered through (display/audit) and the manifest-list digest —
    # the sole trust anchor `podman pull <repo>@<digest>` verifies.
    image_ref: str = ""
    image_digest: str = ""     # sha256:<64-hex>
    resolved_at: str = ""      # UTC ISO8601
    policy: str = "auto"       # "auto" | "manual" (how this pin was chosen)

    def describe(self) -> str:
        """One human line naming the pin — used by build logs and `source`."""
        what = {
            "release": f"release {self.tag}",
            "prerelease": f"prerelease {self.tag}",
            "branch": f"branch {self.branch} HEAD",
            "manual": f"ref {self.ref}",
        }.get(self.kind, f"ref {self.ref}")
        how = {
            "war": "published WAR",
            "image": "prebuilt image",
        }.get(self.artifact, "source compile")
        commit = f" @ {self.commit[:12]}" if self.commit else ""
        return f"{what}{commit} ({how})"


def pin_path(runner: Runner, app: AppSource) -> Path:
    # Beside .build-mode/.schema-fingerprint: $EMR_HOME/build is the CLI's
    # instance-state home. Nothing in a pin is secret (public tags, SHAs,
    # release-asset URLs), so default 0644 root-owned is fine.
    return runner.settings.emr_home / "build" / app.pin_file


def read_pin(runner: Runner, app: AppSource) -> Optional[SourcePin]:
    """The persisted pin, or None. Corrupt/unreadable degrades to None with a
    warning — an auto build then re-resolves (or fails with guidance when
    offline); a half-written file must never crash every build verb."""
    path = pin_path(runner, app)
    try:
        raw = path.read_text()
    except FileNotFoundError:
        return None
    except OSError as e:
        # An EXISTING pin that cannot be read is not "no pin": degrading
        # silently would let the next auto build re-resolve — and possibly
        # move to a newer release — with no operator-visible signal, the
        # exact drift the pin exists to prevent. Warn, then degrade.
        warn(
            f"{path} exists but could not be read ({e}) — ignoring it; the next "
            f"auto build re-resolves and MAY move to a newer release (fix the "
            f"file, or 'carlos-ctl source set' pins manually)"
        )
        return None
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
        pin = SourcePin(
            ref=str(data["ref"]),
            kind=str(data["kind"]),
            tag=str(data.get("tag", "")),
            branch=str(data.get("branch", "")),
            commit=str(data.get("commit", "")),
            artifact=str(data.get("artifact", "source")),
            war_url=str(data.get("war_url", "")),
            war_sha256=str(data.get("war_sha256", "")),
            image_ref=str(data.get("image_ref", "")),
            image_digest=str(data.get("image_digest", "")),
            resolved_at=str(data.get("resolved_at", "")),
            policy=str(data.get("policy", "auto")),
        )
    except (KeyError, ValueError, TypeError) as e:
        warn(
            f"{path} is unreadable as a source pin ({e}) — ignoring it; the next "
            f"auto build re-resolves (or 'carlos-ctl source set' pins manually)"
        )
        return None
    # Structural validation. Every pin write_pin produces has a 40-hex ref
    # (policy pins resolve commits; `set` accepts only sha/tag/branch, all
    # commit-resolved), a known kind, and — for a WAR pin — a usable
    # url+sha256 pair. Anything else is corruption or a hand edit; degrading
    # to None here beats a `--build-arg CARLOS_REF=None` dying deep inside
    # podman with an error that reads like a Containerfile bug.
    if (
        not _SHA40.match(pin.ref)
        or pin.kind not in ("release", "prerelease", "branch", "manual")
        or pin.artifact not in ("war", "source", "image")
        or (pin.artifact == "war"
            and not (pin.war_url and _SHA256_HEX.match(pin.war_sha256)))
        # An image pin without its digest cannot honor the trust contract
        # (pulls verify the digest, nothing else) — degrade like a WAR pin
        # missing its sha256. Older CLIs reject the unknown artifact value
        # the same way and safely re-resolve.
        or (pin.artifact == "image"
            and not (pin.image_ref and _IMAGE_DIGEST.match(pin.image_digest)))
    ):
        warn(
            f"{path} carries an incomplete or implausible source pin — ignoring it; "
            f"the next auto build re-resolves (or 'carlos-ctl source set' pins "
            f"manually)"
        )
        return None
    return pin


def write_pin(runner: Runner, app: AppSource, pin: SourcePin, *, implicit: bool) -> None:
    """Persist the pin. An explicit `source update`/`set` write failing is a
    hard error (the operator asked for durability); the implicit first-build
    write only warns — the build itself already has its answer for this run,
    and refusing to build over a marker-file write would invert priorities."""
    path = pin_path(runner, app)
    payload = json.dumps({"v": 1, **dataclasses.asdict(pin)}, indent=2) + "\n"
    try:
        # atomic_write (temp + rename): a torn write_text would leave a
        # truncated pin that read_pin degrades to None — and the next auto
        # build would silently re-resolve to a NEWER release, the exact drift
        # the pin exists to prevent. 0644: nothing in a pin is secret.
        atomic_write(path, payload, mode=0o644)
    except OSError as e:
        if not implicit:
            raise CtlError(f"could not write the source pin {path} ({e})") from None
        warn(
            f"could not persist the {app.label} source pin {path} ({e}) — this build "
            f"proceeds, but the NEXT build will resolve again (and may pick a newer "
            f"release)"
        )


# --- GitHub API ---------------------------------------------------------------


def _gh_json(runner: Runner, url: str) -> Optional[object]:
    """One API GET → parsed JSON. None on any failure — network, HTTP error,
    rate limit, bad JSON — so callers can distinguish "unreachable" from "empty
    answer"."""
    out = runner.output([
        "curl", "-fsS", "--max-time", "20",
        "-H", "Accept: application/vnd.github+json",
        "-H", "X-GitHub-Api-Version: 2022-11-28",
        url,
    ], timeout=30)
    if not out:
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


# Release-pagination ceiling: 10 pages x 100 = 1000 releases. Far above any
# plausible history for these repos, and a hard stop keeps a pathological
# API answer from turning one resolve into an unbounded crawl.
_MAX_RELEASE_PAGES = 10


def list_releases(runner: Runner, app: AppSource) -> Optional[List[dict]]:
    """All non-draft releases, newest published first. None = API unreachable
    (distinct from [] = reachable, no releases).

    EVERY page is fetched before sorting: the REST endpoint orders by
    created_at with no sort parameter, so page 1 is not guaranteed to hold
    the newest release by published_at, and an older tag passed to `source
    set` must not be misread as a branch just because it fell off page 1.
    A page N>1 failure returns None like a page-1 failure — a silently
    truncated list could mispick, and "unreachable" is the honest answer.
    Drafts are invisible to consumers and carry no stable assets; a missing
    published_at sorts last (ISO-8601 strings order lexicographically, and
    '' loses every descending comparison)."""
    releases: List[dict] = []
    for page in range(1, _MAX_RELEASE_PAGES + 1):
        data = _gh_json(
            runner,
            f"https://api.github.com/repos/{app.repo}/releases?per_page=100&page={page}",
        )
        if data is None or not isinstance(data, list):
            return None
        releases.extend(r for r in data if isinstance(r, dict) and not r.get("draft"))
        if len(data) < 100:
            break
    releases.sort(key=lambda r: str(r.get("published_at") or ""), reverse=True)
    return releases


def resolve_commit(runner: Runner, app: AppSource, ref: str) -> str:
    """A ref's commit SHA via GET /commits/<ref> (peels annotated tags,
    resolves branch heads). '' on failure."""
    data = _gh_json(runner, f"https://api.github.com/repos/{app.repo}/commits/{ref}")
    if isinstance(data, dict):
        sha = str(data.get("sha") or "")
        if _SHA40.match(sha):
            return sha
    return ""


def detect_war_asset(runner: Runner, app: AppSource, release: dict, tag: str) -> Tuple[str, str]:
    """(download_url, sha256) of the release's published WAR, or ('', '').
    The accepted asset names are the app's release-workflow convention
    (app.war_names; first present wins). The sha comes from the API's own
    digest field when present (authoritative, no extra fetch); a sibling
    <name>.sha256 asset is the fallback for releases published before GitHub
    stamped digests — fetched with -L because release-asset downloads
    redirect to objects.githubusercontent.com."""
    assets = release.get("assets") or []
    by_name = {}
    for a in assets:
        if isinstance(a, dict) and a.get("name"):
            by_name[str(a["name"])] = a
    for name_tpl in app.war_names:
        name = name_tpl.format(tag=tag)
        a = by_name.get(name)
        if a is None:
            continue
        war_url = str(a.get("browser_download_url") or "")
        digest = str(a.get("digest") or "")
        war_sha = ""
        if digest.startswith("sha256:") and _SHA256_HEX.match(digest[7:]):
            war_sha = digest[7:]
        if war_url and not war_sha:
            sha_a = by_name.get(f"{name}.sha256")
            sha_url = str(sha_a.get("browser_download_url") or "") if sha_a else ""
            if sha_url:
                # The .sha256 file is `sha256sum` output: "<hex>  <filename>".
                out = runner.output([
                    "curl", "-fsSL", "--max-time", "20", sha_url,
                ], timeout=30)
                first = out.split()[0].lower() if out.split() else ""
                if _SHA256_HEX.match(first):
                    war_sha = first
        return war_url, war_sha
    return "", ""


def _image_repo(runner: Runner, app: AppSource) -> str:
    """<APP>_IMAGE_REPO with any accidental :tag/@digest suffix refused —
    the repo is combined with the pinned release tag and the resolved
    digest; a value already carrying either would build a garbage ref."""
    value = runner.settings.get(f"{app.prefix}_IMAGE_REPO").strip().rstrip("/")
    # A colon after the last slash is a tag separator (registry ports sit
    # before a slash: reg:5000/x is fine, ghcr.io/x:latest is not). A value
    # with no slash at all is a bare host — fail fast here with the intended
    # guidance instead of a later, less direct "no published image".
    tail = value.rsplit("/", 1)[-1]
    if not value or "/" not in value or "@" in value or ":" in tail:
        raise CtlError(
            f"{app.prefix}_IMAGE_REPO='{value}' must be a bare registry repository "
            f"(host/namespace/name — no :tag, no @digest); the tag comes from the "
            f"pinned release and the digest from the registry at pin time"
        )
    return value


def _header_value(raw: str, name: str) -> str:
    """The (last) value of one HTTP response header from curl -I output,
    matched case-insensitively; '' when absent."""
    found = ""
    for line in raw.splitlines():
        key, _, value = line.partition(":")
        if key.strip().lower() == name:
            found = value.strip()
    return found


def resolve_image_digest(runner: Runner, image_repo: str, tag: str) -> str:
    """The manifest-list digest of <image_repo>:<tag> via the OCI
    distribution API, or '' on any failure. The docker-content-digest header
    is the exact value `podman pull <repo>@sha256:...` verifies — for the
    multi-arch lists the publish workflow pushes, that is the LIST digest,
    which resolves the right per-arch image on every host. Same Runner+curl
    boundary as the GitHub API calls, so both test suites stub one seam.

    Auth follows the distribution spec's challenge flow, so a configured
    mirror works like ghcr does: an unauthenticated HEAD first (an anonymous
    registry answers the digest outright); on a Bearer challenge, fetch a
    pull token from the ADVERTISED realm (never a hardcoded endpoint,
    accepting `token` or `access_token`) and retry with it."""
    host, _, path = image_repo.partition("/")
    if not host or not path:
        return ""
    # HEAD, not GET: only the digest header is needed, never the manifest
    # body. Every list+manifest media type is accepted so the registry
    # answers with the canonical digest of whatever it stores.
    accept = (
        "Accept: application/vnd.oci.image.index.v1+json, "
        "application/vnd.docker.distribution.manifest.list.v2+json, "
        "application/vnd.oci.image.manifest.v1+json, "
        "application/vnd.docker.distribution.manifest.v2+json"
    )
    url = f"https://{host}/v2/{path}/manifests/{tag}"
    # Probe WITHOUT -f: a 401 must still yield its headers — they carry the
    # WWW-Authenticate challenge that names the token realm.
    out = runner.output([
        "curl", "-sSI", "--max-time", "20", "-H", accept, url,
    ], timeout=30)
    digest = _header_value(out, "docker-content-digest").lower()
    if _IMAGE_DIGEST.match(digest):
        return digest
    challenge = _header_value(out, "www-authenticate")
    if not challenge.lower().startswith("bearer"):
        return ""
    fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    realm = fields.get("realm", "")
    if not realm.startswith("https://"):
        # Never chase a plaintext (or garbage) token endpoint: the token
        # gates nothing secret here, but an http realm is a broken or
        # hostile registry either way.
        return ""
    service = quote(fields.get("service", host), safe="")
    scope = quote(fields.get("scope", f"repository:{path}:pull"), safe=":/")
    sep = "&" if "?" in realm else "?"
    tok_raw = runner.output([
        "curl", "-fsS", "--max-time", "20",
        f"{realm}{sep}service={service}&scope={scope}",
    ], timeout=30)
    token = ""
    if tok_raw:
        try:
            data = json.loads(tok_raw)
            token = str(data.get("token") or data.get("access_token") or "")
        except ValueError:
            token = ""
    if not token:
        return ""
    out = runner.output([
        "curl", "-fsSI", "--max-time", "20",
        "-H", f"Authorization: Bearer {token}", "-H", accept, url,
    ], timeout=30)
    digest = _header_value(out, "docker-content-digest").lower()
    return digest if _IMAGE_DIGEST.match(digest) else ""


# --- policy -------------------------------------------------------------------


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _artifact_cfg(runner: Runner, app: AppSource) -> str:
    """<APP>_ARTIFACT, validated. This is a CLOSED enum: a typo'd value
    (`Source`, a YAML `True`) must fail loudly, not silently select an
    artifact the operator did not choose — the two historical readers even
    disagreed on the fallback (release resolution read non-`source` as
    prefer-WAR, manual mode read non-`war` as source)."""
    value = runner.settings.get(f"{app.prefix}_ARTIFACT")
    if value not in ("auto", "war", "source", "image"):
        raise CtlError(
            f"{app.prefix}_ARTIFACT='{value}' is not a recognized artifact — use "
            f"auto (prefer the release's published WAR), war, source, or image "
            f"(pull the release's prebuilt image by digest)"
        )
    return value


def _offline_error(app: AppSource) -> CtlError:
    return CtlError(
        f"cannot resolve the {app.label} version: the GitHub API "
        f"(api.github.com/repos/{app.repo}) is unreachable or rate-limited "
        f"(unauthenticated quota is 60 requests/hour) and no source pin exists. "
        f"Pin manually — 'carlos-ctl source set"
        f"{' --drugref' if app is DRUGREF else ''} <release-tag|branch|40-hex-sha>' — "
        f"or set a specific ref in host_vars "
        f"({'carlos_drugref_ref' if app is DRUGREF else 'carlos_ref'})"
    )


def _pin_release(runner: Runner, app: AppSource, release: dict, *, policy: str) -> SourcePin:
    """Build a pin for one chosen release: resolve the tag to its commit
    (tags are mutable; the SHA is what source builds fetch) and detect the
    published WAR per the artifact policy."""
    tag = str(release.get("tag_name") or "")
    kind = "prerelease" if release.get("prerelease") else "release"
    if not tag:
        # A release with no tag has no immutable identity to pin (and its
        # asset names cannot be derived) — fail readably rather than issuing
        # GET /commits/ (the list endpoint) and dying on its answer shape.
        raise CtlError(
            f"a {app.repo} {kind} carries no tag_name — refusing to pin it; retry, "
            f"or pin explicitly with 'carlos-ctl source set'"
        )
    commit = resolve_commit(runner, app, tag)
    if not commit:
        # The releases list answered but /commits did not (partial outage or
        # a deleted tag). A release pin without its immutable commit cannot
        # honor the no-drift contract for source builds — fail with guidance
        # rather than silently pinning the mutable tag name.
        raise CtlError(
            f"resolved {app.label} {kind} {tag} but could not resolve its commit SHA "
            f"via the GitHub API — retry, or pin explicitly with 'carlos-ctl source set'"
        )
    war_url, war_sha = detect_war_asset(runner, app, release, tag)
    artifact_cfg = _artifact_cfg(runner, app)
    if artifact_cfg == "image":
        # Prebuilt image: the digest is resolved NOW and recorded — every
        # later build pulls offline-decided, by digest. The WAR url+sha (when
        # the release publishes one) is kept so flipping <APP>_ARTIFACT back
        # to war/auto later is free, mirroring the forced-source contract.
        repo = _image_repo(runner, app)
        digest = resolve_image_digest(runner, repo, tag)
        if not digest:
            raise CtlError(
                f"no published image for {app.label} {kind} {tag} at {repo}:{tag} — "
                f"prebuilt images are published per app release by a MANUAL dispatch "
                f"of carlos-podman's 'Publish Images' workflow (Actions tab); dispatch "
                f"it for this release, check {app.prefix}_IMAGE_REPO, or fall back "
                f"with {app.prefix}_ARTIFACT=auto/war/source"
            )
        return SourcePin(
            ref=commit, kind=kind, tag=tag, commit=commit, artifact="image",
            war_url=war_url if (war_url and war_sha) else "",
            war_sha256=war_sha if (war_url and war_sha) else "",
            image_ref=f"{repo}:{tag}", image_digest=digest,
            resolved_at=_now_iso(), policy=policy,
        )
    if artifact_cfg == "war" or (artifact_cfg == "auto" and war_url and war_sha):
        if not (war_url and war_sha):
            raise CtlError(
                f"WAR artifact requested (--artifact war / {app.prefix}_ARTIFACT=war) "
                f"but {app.label} {kind} {tag} publishes no verifiable WAR asset "
                f"({' / '.join(n.format(tag=tag) for n in app.war_names)} with a "
                f"sha256) — use auto/source, or pick a release that ships one"
            )
        artifact, url, sha = "war", war_url, war_sha
    else:
        if artifact_cfg == "auto" and war_url and not war_sha:
            warn(
                f"{app.label} {kind} {tag} publishes a WAR but no sha256 could be "
                f"determined — an unverifiable download is refused; compiling from "
                f"source instead"
            )
        elif artifact_cfg == "auto" and not war_url:
            log(f"{app.label} {kind} {tag} publishes no WAR asset — compiling from source")
        # A forced-source pin KEEPS a verifiable WAR's url+sha: flipping back
        # later (<APP>_ARTIFACT=war, or a re-`set`) must not need the network
        # — the documented one-run-override contract depends on it.
        artifact = "source"
        url, sha = (war_url, war_sha) if (war_url and war_sha) else ("", "")
    return SourcePin(
        ref=commit, kind=kind, tag=tag, commit=commit, artifact=artifact,
        war_url=url, war_sha256=sha, resolved_at=_now_iso(), policy=policy,
    )


def _pin_branch(runner: Runner, app: AppSource, branch: str, *, policy: str) -> SourcePin:
    commit = resolve_commit(runner, app, branch)
    if not commit:
        raise CtlError(
            f"could not resolve {app.label} branch '{branch}' HEAD via the GitHub API "
            f"— check the branch name ({app.prefix}_SOURCE_BRANCH) and connectivity, "
            f"or pin a 40-hex commit with 'carlos-ctl source set'"
        )
    branch_artifact = _artifact_cfg(runner, app)
    if branch_artifact in ("war", "image"):
        raise CtlError(
            f"a {branch_artifact} artifact (--artifact {branch_artifact} / "
            f"{app.prefix}_ARTIFACT={branch_artifact}) cannot be satisfied from a "
            f"branch (only releases publish WAR assets and prebuilt images) — use "
            f"auto/source"
        )
    return SourcePin(
        ref=commit, kind="branch", branch=branch, commit=commit, artifact="source",
        resolved_at=_now_iso(), policy=policy,
    )


def resolve_policy(runner: Runner, app: AppSource) -> SourcePin:
    """The default resolution chain: newest non-prerelease release by publish
    time → newest prerelease → <APP>_SOURCE_BRANCH HEAD. Raises CtlError with
    pin-manually guidance when the API is unreachable."""
    releases = list_releases(runner, app)
    if releases is None:
        raise _offline_error(app)
    stable = [r for r in releases if not r.get("prerelease")]
    if stable:
        return _pin_release(runner, app, stable[0], policy="auto")
    if releases:
        log(
            f"{app.repo} has no non-prerelease release yet — falling back to the "
            f"newest prerelease"
        )
        return _pin_release(runner, app, releases[0], policy="auto")
    branch = runner.settings.get(f"{app.prefix}_SOURCE_BRANCH")
    log(f"{app.repo} has no releases yet — falling back to branch {branch} HEAD")
    return _pin_branch(runner, app, branch, policy="auto")


# --- the build entry point ----------------------------------------------------


def _manual_pin(runner: Runner, app: AppSource) -> SourcePin:
    """Manual mode (<APP>_REF != auto): the historical semantics, verbatim —
    the configured ref (branch/tag/sha, e.g. an operator tracking `develop`
    or `master` deliberately) builds from source, no network, no pin file.
    Two additions: <APP>_ARTIFACT=war works here too when the operator
    supplies the URL+sha explicitly (the offline/air-gapped WAR channel),
    and <APP>_ARTIFACT=image with an explicit <APP>_IMAGE_DIGEST (its
    prebuilt-image twin, handled first below)."""
    s = runner.settings
    ref = s.get(f"{app.prefix}_REF")
    artifact_cfg = _artifact_cfg(runner, app)
    if artifact_cfg == "image":
        # The image twin of the manual WAR channel below: the operator names
        # the tag (<APP>_REF) and supplies the digest explicitly — no
        # registry call, the air-gapped/mirror path. The digest is the trust
        # anchor; accept it with or without the sha256: prefix.
        digest = s.get(f"{app.prefix}_IMAGE_DIGEST").lower().strip()
        if digest and not digest.startswith("sha256:"):
            digest = f"sha256:{digest}"
        if not _IMAGE_DIGEST.match(digest):
            raise CtlError(
                f"{app.prefix}_ARTIFACT=image with a manual {app.prefix}_REF needs an "
                f"explicit {app.prefix}_IMAGE_DIGEST (the image's sha256 manifest-list "
                f"digest, printed by the Publish Images run summary) — or use "
                f"{app.prefix}_REF=auto / 'carlos-ctl source set' to have it resolved "
                f"from the registry"
            )
        return SourcePin(
            ref=ref, kind="manual", commit=ref if _SHA40.match(ref) else "",
            artifact="image", image_ref=f"{_image_repo(runner, app)}:{ref}",
            image_digest=digest, policy="manual",
        )
    if artifact_cfg == "war":
        url = s.get(f"{app.prefix}_WAR_URL")
        sha = s.get(f"{app.prefix}_WAR_SHA256").lower()
        if not url or not _SHA256_HEX.match(sha):
            raise CtlError(
                f"{app.prefix}_ARTIFACT=war with a manual {app.prefix}_REF needs "
                f"explicit {app.prefix}_WAR_URL and {app.prefix}_WAR_SHA256 (64-hex) — "
                f"or use {app.prefix}_REF=auto / 'carlos-ctl source set' to have them "
                f"resolved from the release"
            )
        return SourcePin(
            ref=ref, kind="manual", commit=ref if _SHA40.match(ref) else "",
            artifact="war", war_url=url, war_sha256=sha, policy="manual",
        )
    return SourcePin(
        ref=ref, kind="manual", commit=ref if _SHA40.match(ref) else "",
        artifact="source", policy="manual",
    )


def _resolve_app(runner: Runner, app: AppSource) -> Tuple[SourcePin, bool]:
    """One app's build selection WITHOUT persisting anything. Returns
    (pin, needs_persist): needs_persist is True only for a fresh policy
    resolve whose pin has not been written yet — the caller decides when
    (resolve_for_build: immediately; resolve_pair_for_build: only after
    BOTH apps resolved, so a second-app failure cannot leave a half-pinned
    pair behind)."""
    s = runner.settings
    if s.get(f"{app.prefix}_REF") != "auto":
        return _manual_pin(runner, app), False
    pin = read_pin(runner, app)
    if pin is None:
        return resolve_policy(runner, app), True
    forced = _artifact_cfg(runner, app)
    if forced == "war" and pin.artifact != "war":
        if not (pin.war_url and pin.war_sha256):
            raise CtlError(
                f"{app.prefix}_ARTIFACT=war but the pinned {app.label} "
                f"{pin.describe()} has no verifiable WAR asset — 'carlos-ctl source "
                f"update' to re-resolve, or {app.prefix}_ARTIFACT=auto/source"
            )
        pin = dataclasses.replace(pin, artifact="war")
    elif forced == "source" and pin.artifact != "source":
        # One-run override: the pin keeps its WAR data so flipping back is free.
        pin = dataclasses.replace(pin, artifact="source")
    elif forced == "image" and pin.artifact != "image":
        # Image digests are resolved only when the pin was made under
        # ARTIFACT=image (no registry calls for default users), so a pin
        # predating the flip has no digest to pull by — re-resolving is the
        # only honest path.
        if not (pin.image_ref and pin.image_digest):
            raise CtlError(
                f"{app.prefix}_ARTIFACT=image but the pinned {app.label} "
                f"{pin.describe()} carries no image digest — 'carlos-ctl source "
                f"update' to re-resolve (records the published image's digest), or "
                f"{app.prefix}_ARTIFACT=auto/war/source"
            )
        pin = dataclasses.replace(pin, artifact="image")
    return pin, False


def _persist_fresh(runner: Runner, app: AppSource, pin: SourcePin) -> None:
    write_pin(runner, app, pin, implicit=True)
    log(
        f"pinned {app.label} source: {pin.describe()} — future builds stay on "
        f"this until 'carlos-ctl source update' (or set/clear)"
    )


def resolve_for_build(runner: Runner, app: AppSource) -> SourcePin:
    """What `build` should build for one app, resolved exactly once per
    selection:

    - manual <APP>_REF → passthrough (no network, no pin);
    - auto + existing pin → the pin, offline (<APP>_ARTIFACT=war/source may
      override the pinned artifact for THIS run without rewriting the pin);
    - auto + no pin → resolve per policy, PERSIST, return.
    """
    pin, needs_persist = _resolve_app(runner, app)
    if needs_persist:
        _persist_fresh(runner, app, pin)
    return pin


def resolve_pair_for_build(runner: Runner) -> Tuple[SourcePin, SourcePin]:
    """Both apps' build selections, resolved BEFORE either fresh pin is
    persisted: a DrugRef resolution failure (rate limit mid-pair, partial
    outage) must abort the build with NO pin written — not leave CARLOS
    pinned at one time and DrugRef unpinned for a later resolve, the
    half-updated pair the sibling-alignment invariant forbids."""
    carlos_pin, carlos_fresh = _resolve_app(runner, CARLOS)
    drugref_pin, drugref_fresh = _resolve_app(runner, DRUGREF)
    if carlos_fresh:
        _persist_fresh(runner, CARLOS, carlos_pin)
    if drugref_fresh:
        _persist_fresh(runner, DRUGREF, drugref_pin)
    return carlos_pin, drugref_pin


# --- the `source` verb --------------------------------------------------------


def _manual_key(app: AppSource) -> str:
    return "carlos_drugref_ref" if app is DRUGREF else "carlos_ref"


def _print_app(runner: Runner, app: AppSource) -> None:
    s = runner.settings
    ref_cfg = s.get(f"{app.prefix}_REF")
    pin = read_pin(runner, app)
    if pin is None:
        log(f"{app.label}: no source pin recorded")
    else:
        log(f"{app.label}: {pin.describe()}")
        if pin.tag:
            print(f"    tag:          {pin.tag}")
        if pin.branch:
            print(f"    branch:       {pin.branch}")
        if pin.commit:
            print(f"    commit:       {pin.commit}")
        print(f"    artifact:     {pin.artifact}")
        if pin.war_url:
            print(f"    war url:      {pin.war_url}")
            print(f"    war sha256:   {pin.war_sha256}")
        if pin.image_ref:
            print(f"    image ref:    {pin.image_ref}")
            print(f"    image digest: {pin.image_digest}")
        if pin.resolved_at:
            print(f"    resolved at:  {pin.resolved_at} ({pin.policy})")
        print(f"    pin file:     {pin_path(runner, app)}")
    if ref_cfg != "auto":
        warn(
            f"{app.prefix}_REF={ref_cfg} is set (manual mode) — the {app.label} pin "
            f"is ignored; builds use that ref until {_manual_key(app)}/"
            f"{app.prefix}_REF is 'auto'"
        )
    elif pin is None:
        log(
            f"next build resolves the newest {app.repo} release (release > "
            f"prerelease > {s.get(f'{app.prefix}_SOURCE_BRANCH')} HEAD) and pins it"
        )
    else:
        # `source` is the documented answer to "what will the next build do"
        # — when <APP>_ARTIFACT forces the OTHER side of the pinned artifact
        # (resolve_for_build applies exactly that override every build), the
        # report must say so instead of echoing the pin.
        forced = _artifact_cfg(runner, app)
        if forced != "auto" and forced != pin.artifact:
            if forced == "war" and not (pin.war_url and pin.war_sha256):
                warn(
                    f"{app.prefix}_ARTIFACT=war forces the WAR, but this pin carries "
                    f"no verifiable WAR asset — builds will REFUSE until "
                    f"'carlos-ctl source update' re-resolves or {app.prefix}_ARTIFACT "
                    f"is auto/source"
                )
            elif forced == "image" and not (pin.image_ref and pin.image_digest):
                warn(
                    f"{app.prefix}_ARTIFACT=image forces the prebuilt image, but this "
                    f"pin carries no image digest — builds will REFUSE until "
                    f"'carlos-ctl source update' re-resolves or {app.prefix}_ARTIFACT "
                    f"is auto/war/source"
                )
            else:
                log(
                    f"NOTE: {app.prefix}_ARTIFACT={forced} overrides the pinned "
                    f"artifact — the next {app.label} build uses {forced}"
                )


def cmd_source(runner: Runner, args: List[str]) -> int:
    """show / update / set / clear — see _USAGE. `show` is read-only; the
    writing sub-verbs run under the per-instance mutating lock (cli._gating)
    so a `source update` cannot interleave with a running build's resolve."""
    if not args or args == ["show"]:
        for app in APPS:
            _print_app(runner, app)
        if all(
            runner.settings.get(f"{a.prefix}_REF") == "auto"
            and read_pin(runner, a) is not None
            for a in APPS
        ):
            log("next build uses the pins above (no network) — 'carlos-ctl source "
                "update' moves them to the newest releases")
        return 0
    verb, rest = args[0], args[1:]
    if verb == "update":
        if rest:
            raise CtlError(_USAGE)
        # Refresh every app still under auto policy; a manual <APP>_REF masks
        # its pin entirely, so re-resolving it would only mislead — say so
        # and leave it alone.
        auto_apps = []
        for app in APPS:
            if runner.settings.get(f"{app.prefix}_REF") != "auto":
                warn(
                    f"{app.label}: {app.prefix}_REF="
                    f"{runner.settings.get(f'{app.prefix}_REF')} is a manual ref — "
                    f"skipping (set {_manual_key(app)} to 'auto' to manage it here)"
                )
                continue
            auto_apps.append(app)
        if not auto_apps:
            log("nothing to update — every app ref is manual; there is no pin to move")
            return 0
        # Resolve EVERY app before writing ANY pin: a mid-loop failure (rate
        # limit, one repo's partial outage) must not leave the pair
        # half-updated — the sibling-alignment invariant the provisioning
        # assert preaches applies to this verb first of all.
        resolved = [
            (app, read_pin(runner, app), resolve_policy(runner, app))
            for app in auto_apps
        ]
        # Best-effort pair atomicity for the WRITES too: if a later pin write
        # fails (disk full between writes), restore the earlier apps' previous
        # pins rather than leaving a half-updated pair.
        written = []
        try:
            for app, before, pin in resolved:
                write_pin(runner, app, pin, implicit=False)
                written.append((app, before))
                if before is not None and (before.ref, before.artifact) != (pin.ref, pin.artifact):
                    log(f"{app.label} updated: {before.describe()} -> {pin.describe()}")
                elif before is not None:
                    log(f"{app.label} already current: {pin.describe()}")
                else:
                    log(f"{app.label} pinned: {pin.describe()}")
        except CtlError:
            for app, before in written:
                try:
                    if before is not None:
                        write_pin(runner, app, before, implicit=True)
                    else:
                        pin_path(runner, app).unlink(missing_ok=True)
                except OSError:
                    pass
            if written:
                warn(
                    "the failed update was rolled back — earlier pins were restored "
                    "to their previous state (best effort)"
                )
            raise
        log("deploy with 'carlos-ctl rebuild'")
        return 0
    if verb == "clear":
        if rest:
            raise CtlError(_USAGE)
        for app in APPS:
            path = pin_path(runner, app)
            try:
                path.unlink()
                log(f"cleared {path} — the next auto build re-resolves and re-pins")
            except FileNotFoundError:
                log(f"{app.label}: no pin to clear")
            except OSError as e:
                raise CtlError(f"could not remove {path} ({e})") from None
        return 0
    if verb == "set":
        target: AppSource = CARLOS
        spec = ""
        artifact = ""
        i = 0
        while i < len(rest):
            a = rest[i]
            if a == "--drugref":
                target = DRUGREF
                i += 1
            elif a == "--artifact":
                if i + 1 >= len(rest) or rest[i + 1] not in ("war", "source", "image"):
                    raise CtlError(_USAGE)
                artifact = rest[i + 1]
                i += 2
            elif not a.startswith("-") and not spec:
                spec = a
                i += 1
            else:
                raise CtlError(_USAGE)
        if not spec:
            raise CtlError(_USAGE)
        # The PERSISTENT artifact setting, read before _resolve_set_spec
        # stages any --artifact override into _vals: the setting outlives
        # this command and resolve_for_build re-applies it on every build, so
        # a pin it will fight deserves a warning now, not a refusal later.
        configured = _artifact_cfg(runner, target)
        pin = _resolve_set_spec(runner, target, spec, artifact)
        write_pin(runner, target, pin, implicit=False)
        log(f"pinned {target.label}: {pin.describe()}")
        if configured == "war" and pin.artifact == "source":
            if pin.war_url and pin.war_sha256:
                warn(
                    f"{target.prefix}_ARTIFACT=war is still set — the next build "
                    f"OVERRIDES this pin and deploys the release WAR; set it to "
                    f"auto/source to compile"
                )
            else:
                warn(
                    f"{target.prefix}_ARTIFACT=war is still set and this pin carries "
                    f"no WAR — builds will REFUSE until {target.prefix}_ARTIFACT is "
                    f"auto/source"
                )
        elif configured == "image" and pin.artifact != "image":
            # Same shape as the war/source fight above: the persistent
            # setting re-applies on every build, and this pin (written by an
            # explicit --artifact war/source) has no digest to pull by.
            warn(
                f"{target.prefix}_ARTIFACT=image is still set and this pin carries "
                f"no image digest — builds will REFUSE until "
                f"'carlos-ctl source update' re-resolves or "
                f"{target.prefix}_ARTIFACT is auto/war/source"
            )
        if runner.settings.get(f"{target.prefix}_REF") != "auto":
            warn(
                f"{target.prefix}_REF={runner.settings.get(f'{target.prefix}_REF')} is "
                f"set (manual mode) — this pin takes effect once {_manual_key(target)}/"
                f"{target.prefix}_REF is 'auto'"
            )
        else:
            log("deploy it with 'carlos-ctl rebuild'")
        return 0
    raise CtlError(_USAGE)


def _resolve_set_spec(runner: Runner, app: AppSource, spec: str, artifact: str) -> SourcePin:
    """`source set [--drugref] <spec>`: a 40-hex sha pins OFFLINE
    (kind=manual, source compile — there is no release to hang a WAR off);
    anything else asks the API — a matching release tag pins that release
    (WAR-first unless --artifact source), otherwise the spec is treated as a
    branch name (so `source set develop` / `source set --drugref main`
    pins that branch's CURRENT head, sticky until the next update/set)."""
    s = runner.settings
    # An explicit --artifact wins over <APP>_ARTIFACT for THIS pin on EVERY
    # path. Stage it before branching: _pin_release AND _pin_branch read the
    # setting, so an unstaged flag would be honored on the release path but
    # silently discarded on the others (e.g. `set develop --artifact source`
    # under a persistent <APP>_ARTIFACT=war used to be REFUSED by
    # _pin_branch's setting check — against the operator's explicit ask).
    if artifact:
        s._vals[f"{app.prefix}_ARTIFACT"] = artifact  # noqa: SLF001 — per-run, like rebuild --ref
    effective = artifact or _artifact_cfg(runner, app)
    if _SHA40.match(spec):
        if effective in ("war", "image"):
            # Refuse NOW, not at build time: writing a source pin here while
            # war/image is demanded would report success and then brick every
            # subsequent build (resolve_for_build's forced-artifact check) —
            # the worst outcome for the air-gapped flow this path exists for.
            noun = "WAR asset" if effective == "war" else "prebuilt image"
            raise CtlError(
                f"a bare commit has no {noun} ({noun}s hang off releases)"
                + (
                    f" — 'carlos-ctl source set <release-tag> --artifact {effective}'"
                    if artifact == effective else
                    f" and {app.prefix}_ARTIFACT={effective} demands one — pass "
                    f"--artifact source, pin a release tag, or set "
                    f"{app.prefix}_ARTIFACT to auto/source"
                )
            )
        return SourcePin(
            ref=spec, kind="manual", commit=spec, artifact="source",
            resolved_at=_now_iso(), policy="manual",
        )
    releases = list_releases(runner, app)
    if releases is None:
        raise CtlError(
            f"cannot look up '{spec}' for {app.label}: the GitHub API is unreachable "
            f"or rate-limited — pin a 40-hex commit SHA instead "
            f"('carlos-ctl source set{' --drugref' if app is DRUGREF else ''} <sha>')"
        )
    match = next((r for r in releases if str(r.get("tag_name")) == spec), None)
    if match is not None:
        return _pin_release(runner, app, match, policy="manual")
    if artifact in ("war", "image"):
        raise CtlError(
            f"'{spec}' is not a release tag of {app.repo}, and --artifact {artifact} "
            f"needs a release (branches publish no WAR assets or prebuilt images)"
        )
    return _pin_branch(runner, app, spec, policy="manual")
