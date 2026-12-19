<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 CARLOS Contributors -->
# Managed Ontario and BC releases

The managed installer uses the three packages from the same
[CARLOS release](https://github.com/carlos-emr/carlos/releases/tag/2026.08.0-beta10)
as the Debian installation. The current release is a prerelease for evaluation
on amd64. Test upgrades on a restorable copy before using patient data.

| Component | Podman deployment |
| --- | --- |
| CARLOS | Packaged webapp, configuration preflight and document skeleton on Tomcat 11 and Java 25. Site properties override the built-in defaults. |
| DrugRef | Packaged webapp on loopback port 8180 using the shipped MariaDB JDBC driver. |
| MariaDB | The role retains the pinned image, loopback bind, 32 KiB pages, binlogs, volumes, backup and exporter accounts. The installer never converts a datadir. |
| Clinical tools | A short-lived helper runs packaged carlos-ctl 1.3.7 modules, Flyway, reporting rules and imports. The host CLI continues to manage Podman. |
| Browser | Packaged Chromium and ChromeDriver run as UID 10013 in the app pod. Only scratch space and the instance-specific URL prefix are mounted. Chromium keeps its namespace sandbox. |
| Front door | The nginx CRS pod retains its TLS, throttling, audit and network controls. Two dedicated files hold the release's clinical and form exclusions. Keep local rules in the original site files. |
| Operations | The configured observability profile, log access, alerts, timers, sealing, certificate renewal, restic, point-in-time recovery and multi-instance support remain available. |

The controller verifies [the release hashes](../release/manifest.json) before
staging. The image build checks them again and extracts the package contents.
Debian installation scripts never run on the host or in the images. CI also
checks GitHub provenance against each package producer. To prepare a local
cache with the same checks, use a current authenticated GitHub CLI and run
`python3 tests/parity/verify.py --stage /path/to/packages`. Pass
`CARLOS_RELEASE_DIR=/path/to/packages` to the host CLI. The image build still
needs the pinned base images and distribution package mirrors.

## Fresh installation

1. Follow [standard host setup](../QUICKSTART.md#standard-ontario-or-british-columbia-deployment)
   through the Ansible playbook. Set `carlos_billing_province` to `ON` or
   `BC`, the database name and the clinic time zone. The legacy `generic`
   alias selects ON. Use `sudo carlos-ctl --instance clinicb ...` for a
   named instance.
2. Configure alerts, heartbeat and backup storage. Keep the per-instance
   runtime directory on tmpfs in `/run`. Podman 5.7 gives each container a
   separate memory-backed emptyDir. Dedicated shared directories under
   `/run` carry configuration and TLS files from init containers to consumers.
   The renderer also uses this tmpfs for its private scratch directory.
3. Review the plan and install.

```bash
sudo carlos-ctl install --plan
sudo carlos-ctl config diff
sudo carlos-ctl install
sudo carlos-ctl release-status
sudo carlos-ctl check
```

Use `install --demo` only for an empty evaluation database. The BC demo
loader replaces the provincial specialist directory with fictional entries.

The installer builds and smoke-tests four uniquely tagged candidates before
downtime. It stops the WAF and application and starts the database portion of
the role's pod. The helper migrates the common and provincial schemas, syncs
the restricted report account, replaces the published seed password and
four-digit PIN and loads DrugRef only if its schema is empty. An interrupted
DrugRef load stops deployment. Existing reference data stays in place.

The application starts with Flyway validation enabled. Before opening the
WAF, the controller checks application readiness, two ASA searches and an
actual PDF print. Hosts that restrict user namespaces can fail this gate.
Check the host's namespace and seccomp policy. SYS_CHROOT allows Chromium
to enter its isolated filesystem. Keep the sandbox enabled.

Read the first administrator credential through a private terminal at
`$EMR_HOME/data/release-state/bootstrap/initial-admin.txt`. Change it
immediately and secure or remove the handoff file. A retry preserves a
changed credential. Run the alert test, full backup, restore drill and
off-host key escrow before sealing.

## Existing installations and recovery

Reapply the role. Review drift warnings for locally edited Tomcat, MariaDB
and WAF files. Merge the connector limits, query settings, context and
matching nginx limit declarations before maintenance. The role preserves
locally edited files. Review `config diff` for keys returning to packaged
defaults and required service settings. It prints names only. Conversion
recognizes exact stock lines of the previous full template. Existing
PIN settings, encryption keys, custom site settings and explicit choices
for allergy checking and private consent survive. The previous template
disabled both by default. Review `RX_ALLERGY_CHECKING` and
`privateConsentEnabled` with the clinic. Fresh installs enable both. The in-app rate
limiter keeps its Podman setting because rootless forwarding can combine
client addresses. The WAF blocks by default. Integrator request logging
stays off unless explicitly enabled. If the inventory conflicts with the
existing `billregion`, the installer stops before maintenance. Verify the
clinic province and correct the inventory. Resolve duplicate managed
settings and continued property lines before applying the conversion.
Avoid editing either properties file during conversion. The installer
rechecks both files and checks each one again just before replacement.
If it detects a change, review `config diff` before retrying. External
editors do not share the installer lock.

```bash
sudo carlos-ctl upgrade --plan
sudo carlos-ctl config diff
sudo carlos-ctl upgrade
sudo carlos-ctl db-info
sudo carlos-ctl db-validate
sudo carlos-ctl clinical-check
```

For a pre-Flyway database run `db-baseline --dry-run` while MariaDB is
accessible. Review the package adoption report on a copy before explicit
`db-baseline`. The compatibility option `db-baseline --stamp-only` stops
after the stamp and keeps the clinic offline. Check `db-info` and reconcile
the schema before explicitly running `finish-install` to migrate. If the
stamp itself was interrupted, inspect the history before retrying the
baseline command.

An unknown database, opposite province, stale backup stamp
or failed restore drill blocks automatic migration. Schema updates require a
fresh full backup, a document snapshot and a successful restore drill.
The drill uses the database snapshot ID returned by the backup command,
so changes to the host clock cannot select an older dump.
The scratch database uses the live InnoDB page size and strict mode so
wide BC forms can be restored on the same terms as the source database.
The existing `formRourke2009` exception still applies. That table exceeds
the InnoDB column limit and only has dump-time consistency.
Outside maintenance, the
backup timers retain their existing schedule and repository locking.

Use `release-status` to identify the candidate, recovery snapshot and
previous release. Resolve errors before running `finish-install`. MariaDB
DDL can commit partially. Use `db-repair` only after reconciling the physical
schema with history. A managed `rollback` validates the previous images at
the same schema level. It cannot reverse a migration. After schema changes
restore the matching database snapshot, documents, configuration and images
using the [recovery instructions](../README.md). Pending work is recorded
in `container/guard/pending.json`. Quadlet conditions keep the front door
closed during maintenance. Each retry validates the database again. The
controller permits one WAF start after the clinical checks pass. Quadlet
consumes that permission from a pipe. If the controller exits before the
start, the permission expires. Reapply the role to install both the unit
and the controller changes. A role rerun during an interrupted first
install updates the base pod spec for the next `finish-install`.

A live `backup restore` replaces the old acceptance record before loading
data. If the restore fails, keep the clinic offline and rerun the restore
after fixing the cause. On success, review `release-status` and use
`finish-install` to validate the restored database and reopen the clinic.
This path does not run migrations. By default it uses the committed release.
The last snapshot column in `release-status` identifies the predecessor
backup. Supply its full ID with `--snapshot` to select the associated
images. Later backups on the same release preserve this association. Verify the images and configuration match
the point in time you are recovering, especially after binlog replay.
Recover matching documents, configuration and the secrets bundle (if sealed)
before `finish-install`. MariaDB's system tables are excluded from the dump.
With the app and WAF still stopped, the controller recreates the CARLOS,
DrugRef, backup, exporter and reporting accounts using the recovered
credentials. It verifies the four core logins and resynchronizes the
selected release's reporting grants. On an unsealed rebuild that lacks
`conf/restic/backup-db.env`, the controller creates a backup credential
because the plaintext restic directory is excluded from file backups.
If account recovery fails, correct the stores and retry `finish-install`.
The controller preserves the selected recovery point and runs no migrations.
After a point-in-time or base-dump-only restore, or if you accepted a
failed final binlog shipment, the controller takes a new full backup and
requires a successful restore drill before allowing new writes. This keeps
the discarded binlog history out of future restores.

If the host rebooted mid-restore or mid-stamp, use
`finish-install --database-only` to start MariaDB with the application and
WAF still stopped. This requires an existing maintenance record and an
initialized data volume. Retry an interrupted load with `backup restore`.
If the first adoption restored an unmanaged database, review the restored
schema and explicitly retry `upgrade` or `db-baseline`. Both require a new
verified backup.

`db-migrate` without files uses packaged Flyway. SQL files still use the
existing collation-pinned SQL path. `db-apply-settings` restarts MariaDB
in maintenance and checks live settings. `bootstrap-admin` and `demo-data`
use packaged guards. The separate `build`, `source` and manual deployment
paths support WAR, source and prebuilt images. Managed `rebuild` follows
the release upgrade path.

## Administration

* `cert status` inspects the chain. `cert selfsigned`, `cert manual` and
  `cert acme` follow the inventory TLS mode. Set ACME email and firewall
  policy through Ansible. During maintenance, `cert-renew` and `cert acme`
  can restore missing ACME files. Consumer restarts wait for
  `finish-install`. Self-signed generation includes IP addresses as IP
  subject alternative names. The controller can repair the previous
  self-issued DNS-literal format.
* `rotate db` applies verified core passwords even when reporting fails.
  `--no-restart` keeps the manual restart choice. Retry the reporting grants
  and validation with `db-sync-reporting`. A standalone reseal keeps both
  live application configuration files until the app pod is removed.
* `waf status`, `waf tail 50` and `waf reload` operate on the instance's
  WAF. Treat audit logs as sensitive. `waf detect-only` disables blocking
  for diagnosis. Run `waf blocking` afterwards and verify status.
* `cds-import` and `cds-export` use the packaged delegation, provider and
  filesystem rules. Configure site-specific allowed roots, stores and
  authorizations before use. Container paths under `/exchange` refer to
  the private `data/exchange` directory. Use the invoking administrator's
  sudo identity.
* `o19-preflight` and `import-o19` are experimental. Use a disposable copy,
  package-compatible source bundle and verified recovery procedure. Inspect
  the ledger under `data/release-state/o19-import` before explicitly resuming
  an interrupted import. A pending copy blocks application startup.

## Reproduce the comparison

Run `make check` and `make parity-check`. For an independent clean non-demo
Debian reference with the default database name, run
`sudo python3 tests/parity/verify.py --debian on` or `--debian bc`.
This runs native health and validation commands and checks ordered SQL
output against [the captured digests](../tests/parity/reference.json).
The evidence covers every migration script and checksum, success status,
DrugRef seed completion, product and search counts, storage engines,
reporting grants and an aggregate administrator check. It contains no
patient records or credentials.

On a disposable Linux host with rootless Podman, OpenSSL, Jinja2, PyYAML and bcrypt
installed, run both commands as the Podman user.

```bash
sudo python3 tests/parity/integration.py on --services
sudo python3 tests/parity/integration.py bc --services
```

The harness creates an isolated database, replays the role-generated
application pod and checks repeat provisioning against a site marker. The
full and restore suites use a disposable local restic repository, restore a
document and the full database dump, replay binlogs on a scratch server and
compare checksums on two separately restored tables. The application checks
cover CARLOS, DrugRef and the PDF renderer. The optional `--services` flag adds the role's WAF, database
exporter, vmagent, VictoriaMetrics and Caddy to the isolated test pod. It
checks HTTPS login through the WAF, a challenge for anonymous access and an
authenticated query for live MariaDB metrics. The fixture publishes no host
ports and reads no host journal. Test the actual network split, alert delivery
and log collection on a staging host.

The make targets are `install-integration`, `upgrade-integration`,
`restore-integration` and `clinical-integration` with `PROVINCE=on` or
`PROVINCE=bc`. The repeat test uses the same release. Before a live upgrade,
exercise the actual prior release, off-host restic restore and binlog replay,
certificate renewal, clinical workflows and site-specific imports.
