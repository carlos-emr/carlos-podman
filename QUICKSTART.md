<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 CARLOS Contributors -->
# Quick start: deploy CARLOS with rootless Podman

> **Status: pre-production.** carlos-podman is under active development and
> its interfaces and deployment procedures may change. A site considering
> production use must complete its own technical, security, privacy, backup,
> restore, and regulatory review before using the system with patient
> information. Two installation paths are documented below.

This guide covers:

1. a small sample-data pod for local evaluation; and
2. the standard Ansible deployment for Ontario (`ON`) or British Columbia
   (`BC`), including the WAF, DrugRef, monitoring, backups, and secret sealing.

The sample path runs MariaDB and CARLOS in one rootless Podman pod and publishes
the application only on `127.0.0.1:8443`. It is useful for learning the
container workflow before configuring a standard environment.

## Contents

- [Choose a deployment path](#choose-a-deployment-path)
- [1. Install and check the host tools](#1-install-and-check-the-host-tools)
- [2. Obtain the application image](#2-obtain-the-application-image)
- [3. Create the development configuration](#3-create-the-development-configuration)
- [4. Start the pod](#4-start-the-pod)
- [5. Load the database schema](#5-load-the-database-schema)
- [6. Open CARLOS and complete the first login](#6-open-carlos-and-complete-the-first-login)
- [Stop and restart the development instance](#stop-and-restart-the-development-instance)
- [Remove the development instance](#remove-the-development-instance)
- [Standard Ontario or British Columbia deployment](#standard-ontario-or-british-columbia-deployment)
- [Troubleshooting (sample path)](#troubleshooting-sample-path)

## Choose a deployment path

- **Sample-data evaluation:** continue with steps 1–6. This path uses the
  upstream seeded account and a loopback-only endpoint.
- **Standard ON or BC environment:** review the host concepts in step 1,
  then continue at [Standard Ontario or British Columbia deployment](#standard-ontario-or-british-columbia-deployment).

The sample-data instructions assume that you:

- are comfortable with a Debian or Ubuntu shell, `apt`, and `sudo`;
- understand basic MariaDB concepts such as a database, schema, and root
  password;
- are new to Podman or to running CARLOS as containers; and
- are working on a single-user development machine.

Commands without `sudo` must run as the same non-root user. Podman stores
rootless images, containers, and networks per user, so changing users partway
through the procedure creates a separate Podman environment.

## 1. Install and check the host tools

These package names apply to current Debian and Ubuntu releases:

```bash
sudo apt update
sudo apt install -y \
  podman uidmap slirp4netns passt fuse-overlayfs \
  git curl openssl python3
```

This project requires Podman 4.9 or newer. If `apt` installs an older release,
use the supported backports or vendor repository for your Debian or Ubuntu
version before continuing.

Confirm that Podman works as your normal user:

```bash
podman --version
podman info --format \
  'rootless={{.Host.Security.Rootless}} storage={{.Store.GraphDriverName}} cgroups={{.Host.CgroupsVersion}}'
```

Expected results:

- `rootless=true` confirms that Podman is not using the root-owned container
  store;
- `storage=overlay` is the expected storage driver; `vfs` works but makes
  builds and database I/O much slower; and
- cgroup version `2` is preferred. The development pod does not set resource
  limits, so cgroup delegation is not required for this guide.

### Check subordinate user and group IDs

Rootless Podman maps container users through `/etc/subuid` and `/etc/subgid`.
The account needs at least 65,536 IDs in its first entry in each file.

```bash
USER_NAME=$(id -un)
awk -F: -v user="$USER_NAME" '$1 == user {print FILENAME ": start=" $2 ", count=" $3}' \
  /etc/subuid /etc/subgid
```

You should see one line from each file with `count=65536` or larger. If both
lines are missing, allocate ranges and refresh Podman's user namespace:

```bash
sudo usermod --add-subuids 100000-165535 "$USER_NAME"
sudo usermod --add-subgids 100000-165535 "$USER_NAME"
podman system migrate
```

If only one file lacks an entry, run only the corresponding `--add-subuids` or
`--add-subgids` command. Use ranges assigned by your system administrator if
`100000-165535` is already allocated. Check for overlap before adding it:

```bash
cat /etc/subuid /etc/subgid
```

If an entry exists but its count is below 65,536, do not append a second
entry. Rootless Podman uses the first entry on supported versions. Ask the
system administrator to replace the narrow range, then run
`podman system migrate` as your normal user.

### Check networking and open-file limits

```bash
test -r /dev/net/tun -a -w /dev/net/tun && echo '/dev/net/tun is usable'
ulimit -Sn
ulimit -Hn
```

The build command requests an open-file limit of 65,536. The hard limit shown
by `ulimit -Hn` must be at least 4,096; 65,536 is recommended. If it is lower,
configure a higher limit in `/etc/security/limits.d/` and start a new login
session before continuing.

`/dev/net/tun` must be readable and writable by the user. On Debian and Ubuntu,
the packaged device rule normally configures this automatically. Fix the host
udev or device permissions if the check prints nothing.

## 2. Obtain the application image

Clone this repository if you have not already done so:

```bash
git clone https://github.com/carlos-emr/carlos-podman.git
cd carlos-podman
```

CARLOS publishes GitHub releases, and a release usually ships a prebuilt
`carlos-<tag>.war` — using it skips the long Maven compile. List the releases
and pick the newest one — the full Ansible deployment automates exactly this
policy; see the project guide's
[Choosing the CARLOS and DrugRef versions](README.md#choosing-the-carlos-and-drugref-versions):

```bash
curl -s https://api.github.com/repos/carlos-emr/carlos/releases \
  | grep -E '"(tag_name|prerelease)"'
```

**Option 1 — pull the prebuilt image (fastest, no build at all).** App
releases get a prebuilt multi-arch image on ghcr.io when a maintainer
dispatches this repo's *Publish Images* workflow for them (manual, per
release — a brand-new release may not have its image yet). Pull it **by
digest** (printed in that workflow's run summary, or resolved from the tag)
and tag it as the local image the pod deploys:

```bash
podman pull ghcr.io/carlos-emr/carlos-app@sha256:<digest>
podman tag  ghcr.io/carlos-emr/carlos-app@sha256:<digest> localhost/carlos-app:latest
```

Also record the release's source commit — step 5 checks out the matching
migration files with it:

```bash
CARLOS_TAG=2026.08.0-alpha4     # the release tag whose image you pulled
CARLOS_SHA=$(curl -s "https://api.github.com/repos/carlos-emr/carlos/commits/$CARLOS_TAG" \
  | grep -m1 '"sha"' | cut -d'"' -f4)
test -n "$CARLOS_SHA" && printf 'Image release %s = commit %s\n' "$CARLOS_TAG" "$CARLOS_SHA"
```

Under the full deployment this is `<APP>_ARTIFACT=image` — see the project
guide's [Prebuilt images](README.md#prebuilt-images-app_artifactimage)
subsection for the trust model and air-gap channel. To build locally
instead:

**Option 2 — build from a release WAR (preferred build).** Record its tag, source
commit, and the WAR's sha256 (from the sibling `.war.sha256` asset), then
build with the download stage:

```bash
CARLOS_TAG=2026.08.0-alpha4     # the newest release tag you picked
CARLOS_SHA=$(curl -s "https://api.github.com/repos/carlos-emr/carlos/commits/$CARLOS_TAG" \
  | grep -m1 '"sha"' | cut -d'"' -f4)
WAR_URL="https://github.com/carlos-emr/carlos/releases/download/$CARLOS_TAG/carlos-$CARLOS_TAG.war"
WAR_SHA=$(curl -sL "$WAR_URL.sha256" | cut -d' ' -f1)
test -n "$CARLOS_SHA" && test -n "$WAR_SHA"
printf 'Building CARLOS release %s (commit %s)\n' "$CARLOS_TAG" "$CARLOS_SHA"

podman build --no-cache --ulimit nofile=65536:65536 \
  --build-arg CARLOS_WAR_STAGE=download \
  --build-arg CARLOS_WAR_URL="$WAR_URL" \
  --build-arg CARLOS_WAR_SHA256="$WAR_SHA" \
  --tag localhost/carlos-app:latest \
  --file Containerfile .
```

The WAR is verified against its sha256 inside the build; a mismatch fails the
build.

**Option 3 — compile from source.** Use this when no release exists (build the
`main` branch HEAD — the stable branch `develop` is promoted into for
release — as shown) or
when you want to compile a release's own source (set `CARLOS_SHA` to the
release's source commit instead). Substitute `develop` for `main` if you
deliberately want the development branch:

```bash
CARLOS_SHA=$(git ls-remote https://github.com/carlos-emr/carlos.git main | cut -f1)
test -n "$CARLOS_SHA"
printf 'Building CARLOS commit %s\n' "$CARLOS_SHA"

podman build --no-cache --ulimit nofile=65536:65536 \
  --build-arg CARLOS_REF="$CARLOS_SHA" \
  --tag localhost/carlos-app:latest \
  --file Containerfile .
```

The first source build downloads the application source, base images, and
Maven dependencies. It can take considerably longer than the WAR path (twenty
minutes is normal). Either way, keep the terminal open until Podman prints the
image ID.

Confirm that the image exists:

```bash
podman image inspect localhost/carlos-app:latest \
  --format 'image={{.Id}} created={{.Created}}'
```

## 3. Create the development configuration

The setup helper creates `$HOME/emr` by default, copies the required
configuration files, generates an application encryption key, and renders the
pod specification. It prompts for a MariaDB root password without placing the
password in shell history or process arguments.

```bash
scripts/dev-setup.sh
```

Use a password created for this disposable instance. Do not include `${` or
`#{`; Spring treats those sequences as expressions rather than literal
password characters.

For a British Columbia test instance, run:

```bash
scripts/dev-setup.sh --province BC
```

(`--server-name NAME` sets the rendered server name when you need something
other than the default; `scripts/dev-setup.sh --help` lists every flag.)

For a different instance directory, pass an absolute path and keep the same
value in later commands:

```bash
scripts/dev-setup.sh --emr-home /srv/carlos-dev
export EMR_HOME=/srv/carlos-dev
```

Otherwise, set the default path now:

```bash
export EMR_HOME="$HOME/emr"
```

The helper refuses to overwrite an existing configuration. This protects the
database password and encryption key from an accidental re-render. To start
again, follow [Remove the development instance](#remove-the-development-instance)
instead of using `--force` unless you understand which values will change.

Check the generated files:

```bash
test -s "$EMR_HOME/container/conf/carlos/carlos.properties"
test -s "$EMR_HOME/carlos-app-dev.yaml"
stat -c '%a %n' \
  "$EMR_HOME/container/conf/carlos/carlos.properties" \
  "$EMR_HOME/carlos-app-dev.yaml"
```

Both modes should be `600`.

## 4. Start the pod

```bash
podman kube play "$EMR_HOME/carlos-app-dev.yaml"
podman pod ps
podman ps --pod
```

The pod is named `carlos-app`. On a new instance, MariaDB initializes its data
directory first. The application container then waits for the `carlos` database
that you create in the next step. A `starting` health state is expected at this
point.

Use these commands to follow startup or investigate a stopped container:

```bash
podman logs --tail 100 carlos-app-db
podman logs --tail 100 carlos-app-carlos
podman ps -a --pod
```

Do not rerun `podman kube play` repeatedly while the pod is starting. Load the
database schema first.

## 5. Load the database schema

This step is required once for a new, empty MariaDB data directory. It uses the
migration files from the CARLOS application repository.

Clone that repository beside the deployment repository, or use an existing
checkout:

```bash
cd ..
git clone https://github.com/carlos-emr/carlos.git carlos
cd carlos-podman
```

For reproducible results, check out the same commit used for the image build
(`$CARLOS_SHA` from step 2 — for Options 1 and 2 that is the release's
source commit, for Option 3 the branch commit you resolved; under the full
Ansible deployment `carlos-ctl source` prints the pinned tag and commit):

```bash
cd ../carlos
git checkout "$CARLOS_SHA"
cd ../carlos-podman
```

If you opened a new shell and no longer have `CARLOS_SHA`, use the commit you
printed or recorded in step 2.

Read the development database password into the current shell without echoing
it or saving it in shell history:

```bash
read -rsp 'Development MariaDB root password: ' DB_PW; echo
```

Create the database:

```bash
printf '%s\n' "$DB_PW" | podman exec -i carlos-app-db bash -c \
  'read -r password; export MYSQL_PWD="$password"; mariadb -uroot \
   -e "CREATE DATABASE IF NOT EXISTS carlos DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci"'
```

Apply the migrations in order. The `SET NAMES` line pins the session to the
schema's `utf8mb4_general_ci` collation family — MariaDB 11.4+ images ship
`character_set_collations = utf8mb4=uca1400_ai_ci`, and under that session
default some upstream migrations abort with `ERROR 1267` (illegal mix of
collations) when applied through the mariadb CLI. The following list is for
Ontario:

```bash
MIGRATIONS=../carlos/database/mysql/migration
(
  set -e
  for file in \
    common/V1__baseline_schema.sql \
    on/V1.0.1__on_schema.sql \
    on/V1.0.2__on_data.sql \
    common/V1.0.3__performance_indexes.sql \
    on/V1.0.4__on_performance_indexes.sql \
    common/V1.0.5__restore_live_legacy_common_tables.sql \
    on/V1.0.6__restore_reporting_privilege.sql \
    common/V1.0.7__restore_phcp_diagnosis_groups.sql \
    common/V1.0.8__expand_appointment_type_location.sql \
    common/V1.0.9__remove_carlosdoc_schedule_group_denial.sql \
    common/V1.0.10__seed_default_measurement_groups.sql \
    on/V1.0.11__billing_filename_unique_indexes.sql \
    on/V1.0.12__portable_billing_filename_unique_indexes.sql \
    common/V1.0.13__fix_phcp_diagnosis_group_backfill_collation.sql
  do
    printf 'Applying %s\n' "$file"
    { printf '%s\n' "$DB_PW"
      printf 'SET NAMES utf8mb4 COLLATE utf8mb4_general_ci;\n'
      cat "$MIGRATIONS/$file"; } |
      podman exec -i carlos-app-db bash -c \
        'read -r password; export MYSQL_PWD="$password"; mariadb -uroot carlos'
  done
)
MIGRATION_RC=$?
unset DB_PW
test "$MIGRATION_RC" -eq 0
```

The list is current through V1.0.13. For British Columbia, follow the
ordering in `../carlos/database/mysql/migration/README.md`: use the `bc/`
twins of V1.0.1/V1.0.2/V1.0.6 and drop the Ontario-only
V1.0.4/V1.0.11/V1.0.12. Always check that upstream README for migration
files added after this guide.

One caveat on this loop: the prepended `SET NAMES` line pins the session
only until the client disconnects — unlike `carlos-ctl db-migrate`'s
`--init-command`, it does not re-fire if the client reconnects mid-file.
That is fine for these migrations (each file runs in one connection), but
`db-migrate` remains the supported path.

Under the full Ansible deployment, the supported equivalent is
`sudo carlos-ctl db-migrate <file.sql>...` — it establishes the same
`SET NAMES utf8mb4 COLLATE utf8mb4_general_ci` pin in the same client session
via `--init-command` (the pin must ride the session that executes the SQL; a
prior standalone `SET NAMES` client run does not carry over) and stops
fail-fast on the first SQL error. See the project guide's
[Schema section](README.md#schema) for the `ERROR 1267` background and the
V1.0.7 recovery procedure.

Restart the application container after the schema load so Tomcat opens the
new database cleanly:

```bash
podman restart carlos-app-carlos
podman logs --follow --tail 100 carlos-app-carlos
```

Press `Ctrl-C` to stop following the log; the container continues running.
Then check its state:

```bash
podman ps --filter name=carlos-app-carlos
```

## 6. Open CARLOS and complete the first login

Open this address on the same machine:

<https://127.0.0.1:8443/carlos/>

The development certificate is self-signed, so the browser will display a
certificate warning. Confirm that the address is exactly `127.0.0.1:8443`
before accepting the warning.

The Ontario development data seeds this initial account (development data
only — production deployments ship no default credentials; see the project
guide's [First login](README.md#first-login)):

- username: `carlosdoc`
- password: `carlos2026`
- PIN: `2026`

The first login requires a password change. Complete it immediately. Although
the port listens only on loopback, every local account on the machine can reach
loopback services. Use this guide only on a machine whose local users you
trust.

Check the endpoint from the terminal if the browser does not load:

```bash
curl --insecure --silent --output /dev/null \
  --write-out 'HTTP %{http_code}\n' \
  https://127.0.0.1:8443/carlos/
```

An HTTP `200` response confirms that the login page is available. For other
responses, inspect both container logs:

```bash
podman logs --tail 200 carlos-app-carlos
podman logs --tail 200 carlos-app-db
```

The optional Playwright suite in the CARLOS repository requires additional
browser and database-client setup. Follow the environment instructions at the
top of `scripts/login-playwright-checks.js` and the repository's
[development deployment notes](docs/development-notes.md#run-the-optional-playwright-checks).
It is not required to complete this quick start.

## Stop and restart the development instance

Stop and remove the pod while keeping the database and configuration files:

```bash
podman kube down "$EMR_HOME/carlos-app-dev.yaml"
```

Start it again later:

```bash
podman kube play "$EMR_HOME/carlos-app-dev.yaml"
```

The MariaDB data, documents, and logs remain under `$EMR_HOME`. The database
root-password hash in the pod secret is used only when MariaDB initializes an
empty data directory. Re-rendering the YAML does not change the password of an
existing database.

## Remove the development instance

This permanently deletes the development database and its files:

```bash
podman kube down "$EMR_HOME/carlos-app-dev.yaml" || true
podman secret rm carlos-db-secret 2>/dev/null || true
printf 'Review before deleting: %s\n' "$EMR_HOME"
```

After confirming that `EMR_HOME` points to the disposable development
instance, remove it manually:

```bash
rm -rf -- "$EMR_HOME"
```

## Standard Ontario or British Columbia deployment

The standard path uses Ansible to provision the complete three-pod topology on
a target host. It supports a new ON or BC database and adoption of an existing
OpenO/OSCAR database. Unlike the sample path, it configures the WAF, DrugRef,
monitoring, scheduled backups, systemd units, and secret management.

Because carlos-podman is pre-production software, these steps are not a
production certification. Before using patient information, the organization operating the
system must review and test the deployment, including access controls, TLS,
network exposure, backup destinations, restore procedures, alert delivery,
host hardening, and applicable privacy requirements.

### Prepare the control node

Run Ansible from a Debian or Ubuntu workstation or management host. A Python
virtual environment avoids changing distribution-managed Python packages:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ansible-core passlib 'bcrypt<4.1' netaddr
ansible-galaxy collection install ansible.utils
```

Clone the repository and create a working inventory:

```bash
git clone https://github.com/carlos-emr/carlos-podman.git
cd carlos-podman
cp ansible/inventory.example ansible/inventory
```

Edit `ansible/inventory` so the inventory name identifies the CARLOS instance
and `ansible_host` resolves to the target host. The SSH account must be able to
use `sudo`. Inventory and `host_vars` contain site identity and encrypted
secrets; keep them in access-controlled version control or another managed
configuration store.

### Capture the site configuration

Run the setup wizard from the repository root:

```bash
python3 -m carlos_ctl.cli setup
```

When prompted for **Billing province**, choose `ON` for Ontario or `BC` for
British Columbia (`generic` exists for non-provincial evaluation). The wizard writes
`ansible/host_vars/<instance-name>.yml`. The instance name must match the name
in `ansible/inventory`.

Review every generated value. In particular:

- set the address and DNS name that users will use;
- choose `manual` or `acme` TLS for a publicly trusted certificate, or retain
  `selfsigned` only when the site's review accepts browser trust management;
- configure an alert email or webhook and an off-host heartbeat service;
- configure an off-host restic repository rather than relying on a backup
  stored on the protected host; and
- review all variables and explanations in
  `ansible/roles/carlos_podman/defaults/main.yml`.

The MariaDB root password must be encrypted before the host variables are
stored or committed. If the wizard did not vault it, run:

```bash
ansible-vault encrypt_string --name carlos_db_root_password
```

Paste the resulting `!vault` block over the plaintext
`carlos_db_root_password` value. Store the vault password through the site's
credential-management process; do not commit it beside the encrypted file.

### Provision and build

Preview the Ansible changes, then apply them. Add `--ask-vault-pass` when the
vault password is not supplied by the configured credential store, and use
`--ask-become-pass` when the target account does not have passwordless sudo:

```bash
ansible-playbook -i ansible/inventory ansible/site.yml --check --diff --ask-become-pass
ansible-playbook -i ansible/inventory ansible/site.yml --ask-become-pass
```

The role installs `carlos-ctl` on the target and creates the selected instance.
Log in to the target host before running the remaining commands. The examples
below use the default `$EMR_HOME`.

**Use the managed installer on a fresh amd64 host.** After provisioning
with Ansible, review the [ON and BC release procedure](docs/managed-release.md).
The following commands install the pinned package payloads in the application
pod, migrate the database and validate DrugRef and PDF rendering before the
WAF starts.

~~~bash
sudo EMR_HOME=/usr/local/emr carlos-ctl install --plan
sudo EMR_HOME=/usr/local/emr carlos-ctl install
sudo EMR_HOME=/usr/local/emr carlos-ctl check
~~~

Retrieve the one-time administrator handoff privately from
`$EMR_HOME/data/release-state/bootstrap/initial-admin.txt`. Use `upgrade`
for existing databases and review the separate pre-Flyway adoption steps
first. Skip the manual image and SQL instructions below for managed releases.

Continue with [deployment checks](#complete-the-standard-deployment).

<details>
<summary>Optional manual installation with source, WAR or prebuilt images</summary>


```bash
sudo EMR_HOME=/usr/local/emr carlos-ctl build
sudo EMR_HOME=/usr/local/emr carlos-ctl play
```

The first `build` resolves the newest CARLOS **and** DrugRef GitHub releases
(preferring each release's published, sha256-verified WAR over a source
compile), prints what it chose, and pins both — later builds stay on those
pins until `carlos-ctl source update`. `carlos-ctl source` shows the pins;
the project guide's
[Choosing the CARLOS and DrugRef versions](README.md#choosing-the-carlos-and-drugref-versions)
section covers manual pinning (including tracking a development branch deliberately) and
air-gapped hosts.

On a new database, the first `play` is expected to return nonzero after starting
the database because the CARLOS and DrugRef schemas do not exist yet. This
prevents the deployment from being marked ready before schema initialization.

### Initialize a new ON or BC database

Skip this subsection when adopting an existing OpenO/OSCAR database. Follow the
migration adoption instructions in the CARLOS source repository instead, and
test the upgrade against a restorable copy before using the existing data.

For a new database, clone the CARLOS source and check out the exact release
the deployment runs — `sudo EMR_HOME=/usr/local/emr carlos-ctl source` prints
the pinned tag and commit; `git checkout <that tag>` — so the migrations you
apply match the deployed WAR (a default-branch checkout can carry migrations
newer than the application). Then check
`database/mysql/migration/README.md` in that checkout for the current
migration order, and create the `carlos` database through the local container
boundary:

```bash
sudo EMR_HOME=/usr/local/emr carlos-ctl db -e \
  'CREATE DATABASE IF NOT EXISTS `carlos` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci'
```

(If you customized `carlos_db_name` in host_vars, create that name instead —
`carlos-ctl db-migrate` targets the configured schema.)

Apply `common/` migrations and the selected province's migrations in version
order. For Ontario, use the `on/` files; for British Columbia, use the `bc/`
files. Do not load both province data sets. The migration README in the CARLOS
revision used for the image is authoritative because new migrations may be
added after this document is published.

Apply them with `carlos-ctl db-migrate` (the standard deployment does not
publish MariaDB on a TCP port). It runs each file in a client session pinned
to the schema's `utf8mb4_general_ci` collation family (MariaDB 11.4+ images
default utf8mb4 sessions to `uca1400_ai_ci` via `character_set_collations`,
which makes some upstream migrations abort with `ERROR 1267` when applied
through a plain CLI session) and stops fail-fast at the first SQL error:

```bash
sudo EMR_HOME=/usr/local/emr carlos-ctl db-migrate \
    path/to/first_migration.sql path/to/next_migration.sql
```

Create and load `drugref2` using the procedure in the project guide's
[DrugRef section](README.md#drugref), including its required InnoDB conversion.

</details>

### Complete the standard deployment

After both schemas are ready, run the health, alert and recovery checks. The manual path also needs a second `play`.

```bash
# Only for manual installations, first run sudo EMR_HOME=/usr/local/emr carlos-ctl play
sudo EMR_HOME=/usr/local/emr carlos-ctl check
sudo EMR_HOME=/usr/local/emr carlos-ctl alert-test
sudo EMR_HOME=/usr/local/emr carlos-ctl backup full
sudo EMR_HOME=/usr/local/emr carlos-ctl backup verify
```

Before sealing, escrow the age private key and the complete restic credentials
off-host according to the organization's recovery procedure. Then seal the
runtime secrets:

```bash
sudo EMR_HOME=/usr/local/emr carlos-ctl seal
```

Complete a documented restore exercise, confirm that alerts and the heartbeat
reach their external destinations, replace or trust the TLS certificate as
planned, and review the remaining site-specific settings listed by the setup
wizard. The detailed operational and recovery procedures are in the
[project guide](README.md).

## Troubleshooting (sample path)

The entries below cover the development pod. For a standard deployment,
use the project guide's [Troubleshooting](README.md#troubleshooting)
section and the [Alert → response runbook](README.md#alert--response-runbook).

### The build reports `Too many open files`

Check `ulimit -Hn`. Start a new login session after raising the account's
open-file limit, then repeat the build command with
`--ulimit nofile=65536:65536`.

### The build reports `setgroups 65534 failed`

The first subordinate UID or GID range is too small. Repeat the checks in
[Check subordinate user and group IDs](#check-subordinate-user-and-group-ids),
correct the host allocation, and run `podman system migrate` as the same user
that runs Podman.

### Podman cannot open `/dev/net/tun`

Confirm that your normal user can read and write `/dev/net/tun`. On a managed
host, ask the administrator to correct the device or udev permissions rather
than applying a temporary permission change after every reboot.

### The login page has an empty logo area

A new development database has no clinic logo configured. The empty area above
the login fields is expected. Open `/carlos/` rather than the legacy
`/carlos/index.jsp` path, which uses a simpler logout-page layout.

### The application remains unavailable after loading the schema

Restart the application container and inspect its log:

```bash
podman restart carlos-app-carlos
podman logs --follow --tail 200 carlos-app-carlos
```

A message about a missing `encryption.util.secret.key` means the generated
`carlos.properties` file is missing or was replaced. Stop the pod and rerun the
setup from a clean `$EMR_HOME`.

### `podman kube play` reports permission denied for a mounted file

Confirm that every command in this guide ran as the same non-root user. Then
inspect path ownership and traversal permissions:

```bash
namei -l "$EMR_HOME/container/conf/carlos/carlos.properties"
```

Do not run `podman kube play` with `sudo`; root has a separate Podman store and
will not see the image built by your normal user.
