#!/usr/bin/env bash
#
# mysql-backup.sh - Consistent per-database MySQL/MariaDB dumps with verification and retention.
#
# Usage:
#   ./mysql-backup.sh (-d DB [-d DB ...] | -A) [-o DIR] [-c CNF] [-z gzip|zstd]
#                     [-k DAYS] [-m MIN_KEEP] [-s s3://bucket/prefix] [-n] [-h]
#
#   -d DB       database to dump (repeatable)
#   -A          dump every database except the system schemas
#   -o DIR      output directory (default: /var/backups/mysql)
#   -c CNF      client option file with [client] user/password/host (default: ~/.my.cnf)
#   -z ALGO     gzip (default) or zstd
#   -k DAYS     delete dumps older than DAYS (default: 7)
#   -m N        but always keep the newest N dumps per database (default: 3)
#   -s URI      also copy each verified dump and its .sha256 to S3
#   -n          dry run: show what would be dumped, uploaded and deleted
#
# Credentials are read only from an option file, never from argv, so they do not
# show up in `ps`. Each dump uses --single-transaction; databases holding non-InnoDB
# tables are flagged because that snapshot is not consistent for them.
#
# Examples:
#   ./mysql-backup.sh -d orders -d billing -c /etc/mysql/backup.cnf
#   ./mysql-backup.sh -A -z zstd -k 14 -m 5 -s s3://example-backups/mysql
#   ./mysql-backup.sh -A -n
#
# Exit codes: 0 all dumps OK, 1 a dump failed or a warning was raised, 2 usage or connection error.

set -euo pipefail

OUTPUT_DIR="/var/backups/mysql"
CNF="${HOME}/.my.cnf"
COMPRESS="gzip"
KEEP_DAYS=7
MIN_KEEP=3
S3_URI=""
ALL=false
DRY_RUN=false
DBS=()
SYSTEM_DBS="information_schema performance_schema mysql sys"

status=0
log()  { printf '%s [mysql-backup] %s\n' "$(date '+%Y-%m-%dT%H:%M:%S')" "$*"; }
warn() { log "WARN: $*" >&2; (( status < 1 )) && status=1; return 0; }
die()  { log "ERROR: $*" >&2; exit 2; }
usage() { sed -n '3,28p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

while getopts ":d:Ao:c:z:k:m:s:nh" opt; do
  case "$opt" in
    d) DBS+=("$OPTARG") ;;
    A) ALL=true ;;
    o) OUTPUT_DIR="${OPTARG%/}" ;;
    c) CNF="$OPTARG" ;;
    z) COMPRESS="$OPTARG" ;;
    k) KEEP_DAYS="$OPTARG" ;;
    m) MIN_KEEP="$OPTARG" ;;
    s) S3_URI="${OPTARG%/}" ;;
    n) DRY_RUN=true ;;
    *) usage ;;
  esac
done

$ALL || (( ${#DBS[@]} )) || usage
$ALL && (( ${#DBS[@]} )) && die "use either -d or -A, not both"
[[ "$KEEP_DAYS" =~ ^[0-9]+$ && "$MIN_KEEP" =~ ^[0-9]+$ ]] || die "-k and -m take integers"
case "$COMPRESS" in
  gzip) EXT=gz ;;
  zstd) EXT=zst ;;
  *) die "-z must be gzip or zstd" ;;
esac
[[ -z "$S3_URI" || "$S3_URI" == s3://* ]] || die "-s must be an s3:// URI"

for bin in mysql mysqldump "$COMPRESS" sha256sum; do
  command -v "$bin" >/dev/null || die "$bin not found in PATH"
done
[[ -z "$S3_URI" ]] || command -v aws >/dev/null || die "aws CLI required for -s"

[[ -r "$CNF" ]] || die "option file not readable: $CNF"
# Group/world readable credentials are a finding in every audit; say so but carry on.
perms=$(stat -c '%a' "$CNF" 2>/dev/null || echo "")
[[ -z "$perms" || "$perms" =~ ^[0-7]00$ ]] || warn "$CNF is mode $perms, expected 600"
[[ -z "${MYSQL_PWD:-}" ]] || warn "MYSQL_PWD is set; it is visible in /proc/*/environ, prefer the option file"

# --defaults-extra-file must be the first option for both clients.
MYSQL=(mysql --defaults-extra-file="$CNF" --batch --skip-column-names)
DUMP=(mysqldump --defaults-extra-file="$CNF")

sql() { "${MYSQL[@]}" -e "$1"; }

version=$(sql 'SELECT VERSION()' 2>&1) || die "cannot connect: $version"
log "Connected to server $version"

if $ALL; then
  mapfile -t DBS < <(sql 'SHOW DATABASES' | grep -vxF -f <(tr ' ' '\n' <<<"$SYSTEM_DBS"))
  (( ${#DBS[@]} )) || die "no user databases found"
fi

dump_opts=(--single-transaction --quick --routines --events --triggers --hex-blob
           --no-tablespaces --default-character-set=utf8mb4)
# GTID-enabled MySQL otherwise prepends SET @@GLOBAL.GTID_PURGED, which breaks
# restoring into a server that already has GTIDs. MariaDB has no such flag.
if mysqldump --help 2>/dev/null | grep -q -- '--set-gtid-purged'; then
  dump_opts+=(--set-gtid-purged=OFF)
fi

mkdir -p "$OUTPUT_DIR"
stamp=$(date '+%Y%m%d-%H%M%S')
# Exact stamp shape, so pruning "app" never touches dumps of a database called "app-2".
STAMP_GLOB='[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9]'
tmp=""
trap '[[ -n "$tmp" ]] && rm -f "$tmp"' EXIT

verify() {
  local f=$1
  "$COMPRESS" -t "$f" 2>/dev/null || { echo "compressed stream is corrupt"; return 1; }
  # mysqldump writes this trailer only when it reaches the end without error.
  "$COMPRESS" -dc "$f" | tail -n 3 | grep -q '^-- Dump completed' \
    || { echo "missing 'Dump completed' trailer (truncated dump?)"; return 1; }
}

prune() {
  local db=$1 f n=0
  # Names sort chronologically, so newest-first is a reverse sort.
  while IFS= read -r f; do
    n=$((n + 1))
    (( n <= MIN_KEEP )) && continue
    [[ -n $(find "$f" -mtime "+$KEEP_DAYS") ]] || continue
    if $DRY_RUN; then
      log "  would delete $f"
    else
      rm -f -- "$f" "$f.sha256" && log "  deleted $(basename "$f")"
    fi
  done < <(find "$OUTPUT_DIR" -maxdepth 1 -type f -name "${db}-${STAMP_GLOB}.sql.*" \
             ! -name '*.sha256' ! -name '*.partial' | sort -r)
}

ok=0 failed=0
for db in "${DBS[@]}"; do
  [[ "$db" =~ ^[A-Za-z0-9_$-]+$ ]] || { warn "skipping '$db': unexpected characters in name"; failed=$((failed + 1)); continue; }

  engines=$(sql "SELECT GROUP_CONCAT(DISTINCT ENGINE) FROM information_schema.TABLES
                 WHERE TABLE_SCHEMA='$db' AND TABLE_TYPE='BASE TABLE' AND ENGINE <> 'InnoDB'") \
    || { warn "$db: cannot read information_schema"; failed=$((failed + 1)); continue; }
  [[ -z "$engines" || "$engines" == NULL ]] \
    || warn "$db has non-InnoDB tables ($engines); --single-transaction does not make them consistent"

  file="$OUTPUT_DIR/${db}-${stamp}.sql.${EXT}"
  if $DRY_RUN; then
    log "[dry-run] would dump $db -> $file"
    [[ -z "$S3_URI" ]] || log "[dry-run] would upload to $S3_URI/$db/"
    prune "$db"
    continue
  fi

  log "Dumping $db"
  start=$(date +%s)
  tmp="$file.partial"
  set +e
  "${DUMP[@]}" "${dump_opts[@]}" --databases "$db" | "$COMPRESS" -6 -q > "$tmp"
  rc=("${PIPESTATUS[@]}")
  set -e
  if (( rc[0] != 0 || rc[1] != 0 )); then
    warn "$db: dump failed (mysqldump=${rc[0]} $COMPRESS=${rc[1]})"
    rm -f "$tmp"; tmp=""; failed=$((failed + 1)); continue
  fi
  if ! why=$(verify "$tmp"); then
    warn "$db: verification failed: $why"
    rm -f "$tmp"; tmp=""; failed=$((failed + 1)); continue
  fi
  mv "$tmp" "$file"; tmp=""
  (cd "$OUTPUT_DIR" && sha256sum "$(basename "$file")" > "$(basename "$file").sha256")
  log "  $(basename "$file") $(du -h "$file" | cut -f1) in $(( $(date +%s) - start ))s"

  if [[ -n "$S3_URI" ]]; then
    if aws s3 cp "$file" "$S3_URI/$db/" --only-show-errors \
       && aws s3 cp "$file.sha256" "$S3_URI/$db/" --only-show-errors; then
      log "  uploaded to $S3_URI/$db/"
    else
      warn "$db: S3 upload failed; local copy kept"
    fi
  fi

  ok=$((ok + 1))
  prune "$db"
done

log "Done: $ok ok, $failed failed"
(( failed == 0 )) || status=1
exit "$status"
