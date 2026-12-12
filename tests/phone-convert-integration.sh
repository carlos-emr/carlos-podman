#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 CARLOS Contributors
# Run on a disposable Podman host. Use a locally built CARLOS_IMAGE and
# CARLOS_MIGRATIONS_DIR from the same checkout, without following a release tag.
set -euo pipefail
umask 077

ROOT=$(cd "$(dirname "$0")/.." && pwd)
[[ $(id -u) == 0 ]] || { echo "must run as root (sudo)" >&2; exit 1; }
command -v podman >/dev/null || { echo "podman not installed" >&2; exit 1; }
: "${CARLOS_MIGRATIONS_DIR:?set to the app checkout database/mysql/migration directory}"
: "${CARLOS_IMAGE:?set to a locally built CARLOS application image}"
podman image exists "$CARLOS_IMAGE" || { echo "local application image required" >&2; exit 1; }
SQL="$CARLOS_MIGRATIONS_DIR/common"
PHONE="$SQL/V1.0.59.71__phone_number_columns_and_archive.sql"
ADOPTED="$SQL/V1.0.59.71.1__complete_adopted_phone_columns.sql"
[[ -f $PHONE && -f $ADOPTED ]]
DB_IMAGE=$(sed -nE 's/^carlos_db_image:[[:space:]]*"([^"]+)".*/\1/p' \
    "$ROOT/ansible/roles/carlos_podman/defaults/main.yml")
[[ -n $DB_IMAGE ]]

WORK=$(mktemp -d "${TMPDIR:-/tmp}/carlos-phone.XXXXXX")
INSTANCE="phoneint$RANDOM$RANDOM"
DB="$INSTANCE-app-db"
CREATED=
cleanup() {
    if [[ -n $CREATED ]]; then podman rm -f "$CREATED" >/dev/null; fi
    rm -rf "$WORK"
}
trap cleanup EXIT
mkdir -p "$WORK/container" /run/user/0
MARIADB_ROOT_PASSWORD=$(openssl rand -hex 24)
cat > "$WORK/container/carlos-app.env" <<EOF
INSTANCE=$INSTANCE
SERVICE_USER=root
CARLOS_DB_NAME=carlos
CARLOS_DB_ROOT_PASSWORD=$MARIADB_ROOT_PASSWORD
CARLOS_IMAGE=$CARLOS_IMAGE
EOF
ctl() {
    EMR_HOME="$WORK" ENV_FILE="$WORK/container/carlos-app.env" PYTHONPATH="$ROOT" \
        python3 -m carlos_ctl.cli "$@"
}
query() { ctl db -sN carlos -e "$1"; }

# No published ports or persistent host mounts. Only remove the container we created.
CREATED=$(MARIADB_ROOT_PASSWORD="$MARIADB_ROOT_PASSWORD" podman run -d --name "$DB" \
    --network none --env MARIADB_ROOT_PASSWORD "$DB_IMAGE")
unset MARIADB_ROOT_PASSWORD
for _ in $(seq 1 90); do
    if ctl db -e 'SELECT 1' >/dev/null 2>&1; then break; fi
    sleep 2
done
ctl db -e 'CREATE DATABASE carlos CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci'
ctl db carlos <<'SQL'
CREATE TABLE demographic (
    demographic_no INT PRIMARY KEY, phone VARCHAR(24), phone2 VARCHAR(24)
);
CREATE TABLE demographicExt (
    id INT AUTO_INCREMENT PRIMARY KEY, demographic_no INT, provider_no VARCHAR(8),
    key_val VARCHAR(64), value MEDIUMTEXT, date_time DATETIME
);
INSERT INTO demographic VALUES (7,'(604) 555-0123','555-0124'),(8,'416=555-0125','after lunch');
INSERT INTO demographicExt (demographic_no,key_val,value) VALUES (7,'demo_cell','604-555-0126');
SQL
ctl db-migrate "$PHONE" "$ADOPTED"
[[ $(query 'SELECT COUNT(*) FROM phone_number_original') == 0 ]]
ctl phone-convert --dry-run --local-area-code 604
[[ $(query 'SELECT COUNT(*) FROM phone_number_original') == 0 ]]
[[ $(query 'SELECT phone FROM demographic WHERE demographic_no=7') == '(604) 555-0123' ]]
ctl phone-convert --local-area-code 604
[[ $(query "SELECT COUNT(*) FROM demographic WHERE
    (demographic_no=7 AND phone='+16045550123' AND phone2='+16045550124') OR
    (demographic_no=8 AND phone='+14165550125' AND COALESCE(phone2,'')='')") == 2 ]]
[[ $(query "SELECT value FROM demographicExt WHERE key_val='demo_cell'") == '+16045550126' ]]
[[ $(query "SELECT COUNT(*) FROM demographicExt WHERE key_val='phoneComment'
    AND demographic_no=8 AND value LIKE '%after lunch%'") == 1 ]]
# Five converted phone fields and both added notes must have their own originals.
[[ $(query "SELECT COUNT(DISTINCT table_name,field_name,row_key) FROM phone_number_original
    WHERE route='container-image' AND kind<>'run'") == 7 ]]
[[ $(query "SELECT COUNT(*) FROM phone_number_original WHERE kind='note-added'") == 2 ]]
ctl phone-convert --local-area-code 604 | python3 -c \
    'import json, sys; r=json.load(sys.stdin); sys.exit(r["changed"] != 0 or r["notStored"] != 0)'
[[ $(query "SELECT COUNT(*) FROM phone_number_original WHERE kind<>'run'") == 7 ]]
echo "PASS  SQL, dry run, image conversion, archived originals and repeat conversion"
