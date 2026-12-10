#!/usr/bin/env bash
#
# systemd-unit-gen.sh - Generate a hardened systemd service (and optional timer).
#
# Hand-written units tend to drift: one has Restart=always with no rate limit,
# another runs as root because nobody set User=, a third has a "%" in ExecStart
# that systemd silently expands. This writes a consistent unit with sane restart
# behaviour and a sandboxing profile, quotes the command the way systemd parses
# it, and runs `systemd-analyze verify` when it is available.
#
# Usage:
#   systemd-unit-gen.sh -n NAME [options] -- COMMAND [ARGS...]
#
#   -n NAME       unit name without .service (required)
#   -D TEXT       Description= (default: NAME)
#   -u USER       run as this user (default: DynamicUser=yes, a throwaway UID)
#   -g GROUP      run as this group (default: the user's primary group)
#   -d DIR        WorkingDirectory=
#   -e FILE       EnvironmentFile= (repeatable; prefix with - to make optional)
#   -E KEY=VAL    Environment= (repeatable)
#   -w PATH       extra ReadWritePaths= when sandboxed (repeatable)
#   -t TYPE       simple | exec | notify | forking | oneshot (default: exec)
#   -r POLICY     Restart= policy (default: on-failure; ignored for oneshot)
#   -H LEVEL      sandboxing: none | basic | strict (default: basic)
#   -T CALENDAR   also write NAME.timer with OnCalendar=CALENDAR; forces oneshot
#   -o DIR        write files into DIR instead of printing to stdout
#   -i            install into /etc/systemd/system, daemon-reload and enable
#   -f            overwrite existing unit files on install / -o
#   -h            show this help
#
# Examples:
#   # Print a unit for a Go binary that reads config from /etc/myapp
#   systemd-unit-gen.sh -n myapp -u myapp -d /opt/myapp -e /etc/myapp/env \
#     -- /opt/myapp/bin/myapp --listen :8080
#
#   # Nightly job at 02:30 with a strict sandbox that can only write its state dir
#   systemd-unit-gen.sh -n report-export -H strict -w /var/lib/reports \
#     -T '*-*-* 02:30:00' -o ./units -- /usr/local/bin/export.sh --since '1 day ago'
#
#   # Install and enable (needs root); dry run first with -o
#   sudo systemd-unit-gen.sh -i -n worker -u worker -- /usr/bin/python3 -m worker
#
# Exit codes: 0 generated (and verified, if systemd-analyze exists),
#             1 systemd-analyze reported problems, 2 bad usage or install error.

set -euo pipefail

NAME="" DESC="" RUN_USER="" RUN_GROUP="" WORKDIR=""
TYPE="exec" RESTART="on-failure" HARDEN="basic" CALENDAR=""
OUT_DIR="" INSTALL=0 FORCE=0
ENV_FILES=() ENV_VARS=() RW_PATHS=()
UNIT_DIR="/etc/systemd/system"

usage() {
  sed -n '3,44p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}
die() { echo "error: $*" >&2; exit 2; }
warn() { echo "warning: $*" >&2; }

while getopts ":n:D:u:g:d:e:E:w:t:r:H:T:o:ifh" opt; do
  case "$opt" in
    n) NAME="$OPTARG" ;;
    D) DESC="$OPTARG" ;;
    u) RUN_USER="$OPTARG" ;;
    g) RUN_GROUP="$OPTARG" ;;
    d) WORKDIR="$OPTARG" ;;
    e) ENV_FILES+=("$OPTARG") ;;
    E) ENV_VARS+=("$OPTARG") ;;
    w) RW_PATHS+=("$OPTARG") ;;
    t) TYPE="$OPTARG" ;;
    r) RESTART="$OPTARG" ;;
    H) HARDEN="$OPTARG" ;;
    T) CALENDAR="$OPTARG" ;;
    o) OUT_DIR="$OPTARG" ;;
    i) INSTALL=1 ;;
    f) FORCE=1 ;;
    :) die "-$OPTARG needs a value" ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))
[[ "${1:-}" == "--" ]] && shift
[[ -n "$NAME" && $# -ge 1 ]] || usage

# --- validation ---------------------------------------------------------------

[[ "$NAME" =~ ^[A-Za-z0-9:_.@-]+$ ]] || die "unit name may only contain letters, digits and :_.@-"
NAME="${NAME%.service}"
case "$TYPE" in simple|exec|notify|forking|oneshot) ;; *) die "unknown type: $TYPE" ;; esac
case "$RESTART" in no|always|on-success|on-failure|on-abnormal|on-abort|on-watchdog) ;;
  *) die "unknown restart policy: $RESTART" ;; esac
case "$HARDEN" in none|basic|strict) ;; *) die "hardening must be none, basic or strict" ;; esac
[[ -n "$RUN_GROUP" && -z "$RUN_USER" ]] && die "-g needs -u (DynamicUser picks its own group)"
(( INSTALL )) && [[ -n "$OUT_DIR" ]] && die "-i and -o are mutually exclusive"

if [[ -n "$CALENDAR" ]]; then
  TYPE=oneshot
  # Restart= on a timer-driven oneshot just re-runs a failed batch job in a loop.
  RESTART="no"
fi
[[ "$TYPE" == oneshot && "$RESTART" =~ ^(always|on-success)$ ]] &&
  die "Restart=$RESTART is not allowed for Type=oneshot"

[[ "$1" == /* ]] || warn "ExecStart '$1' is not absolute; systemd will search its own PATH, not yours"
[[ -n "$WORKDIR" && "$WORKDIR" != /* && "$WORKDIR" != "~" ]] && die "-d must be an absolute path"
for p in "${RW_PATHS[@]}"; do [[ "$p" == /* ]] || die "ReadWritePaths must be absolute: $p"; done
for kv in "${ENV_VARS[@]}"; do [[ "$kv" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] || die "bad -E value: $kv"; done
(( ${#RW_PATHS[@]} )) && [[ "$HARDEN" == none ]] && warn "-w has no effect with -H none"

# --- quoting ------------------------------------------------------------------

# systemd splits ExecStart itself: wrap words in double quotes when needed,
# escape \ and ", and double % and $ so specifiers and env expansion don't fire
# on literal text. Users who want $VAR expansion should pass it via -E and
# reference ${VAR} in a wrapper script instead.
sd_quote() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//%/%%}"
  s="${s//\$/\$\$}"
  if [[ -z "$s" || "$s" =~ [[:space:]\;\'] ]]; then
    printf '"%s"' "$s"
  else
    printf '%s' "$s"
  fi
}

exec_line() {
  local out="" a
  for a in "$@"; do out+="${out:+ }$(sd_quote "$a")"; done
  printf '%s' "$out"
}

# --- rendering ----------------------------------------------------------------

render_service() {
  echo "# Generated by systemd-unit-gen.sh on $(date -u '+%Y-%m-%d'); edit the generator flags, not this file."
  echo "[Unit]"
  echo "Description=${DESC:-$NAME}"
  if [[ -z "$CALENDAR" ]]; then
    echo "After=network-online.target"
    echo "Wants=network-online.target"
    # Give up after 5 crashes in 5 minutes instead of flapping forever.
    echo "StartLimitIntervalSec=300"
    echo "StartLimitBurst=5"
  fi
  echo
  echo "[Service]"
  echo "Type=$TYPE"
  echo "ExecStart=$(exec_line "$@")"
  if [[ "$TYPE" != oneshot ]]; then
    echo "Restart=$RESTART"
    echo "RestartSec=5s"
  fi
  if [[ -n "$RUN_USER" ]]; then
    echo "User=$RUN_USER"
    [[ -n "$RUN_GROUP" ]] && echo "Group=$RUN_GROUP"
  else
    echo "DynamicUser=yes"
    echo "StateDirectory=$NAME"
  fi
  [[ -n "$WORKDIR" ]] && echo "WorkingDirectory=$WORKDIR"
  local f kv p
  for f in "${ENV_FILES[@]}"; do echo "EnvironmentFile=$f"; done
  for kv in "${ENV_VARS[@]}"; do echo "Environment=\"$(sd_escape_env "$kv")\""; done
  echo "TimeoutStopSec=30s"
  echo "KillMode=mixed"
  [[ "$TYPE" == oneshot ]] && echo "TimeoutStartSec=6h"

  if [[ "$HARDEN" != none ]]; then
    echo
    echo "# Sandboxing ($HARDEN). Check with: systemd-analyze security $NAME.service"
    echo "NoNewPrivileges=yes"
    echo "PrivateTmp=yes"
    echo "ProtectKernelTunables=yes"
    echo "ProtectKernelModules=yes"
    echo "ProtectKernelLogs=yes"
    echo "ProtectControlGroups=yes"
    echo "RestrictSUIDSGID=yes"
    echo "LockPersonality=yes"
    echo "RestrictRealtime=yes"
    if [[ "$HARDEN" == basic ]]; then
      echo "ProtectSystem=full"
      echo "ProtectHome=read-only"
    else
      echo "ProtectSystem=strict"
      echo "ProtectHome=yes"
      echo "PrivateDevices=yes"
      echo "ProtectClock=yes"
      echo "ProtectHostname=yes"
      echo "RestrictNamespaces=yes"
      echo "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"
      echo "SystemCallArchitectures=native"
      echo "SystemCallFilter=@system-service"
      echo "SystemCallFilter=~@privileged @resources"
      echo "CapabilityBoundingSet="
      echo "UMask=0027"
      # Left out on purpose: MemoryDenyWriteExecute breaks JITs (Java, Node, PyPy).
    fi
    for p in "${RW_PATHS[@]}"; do echo "ReadWritePaths=$p"; done
  fi

  if [[ -z "$CALENDAR" ]]; then
    echo
    echo "[Install]"
    echo "WantedBy=multi-user.target"
  fi
}

# Inside Environment="..." only \ and " need escaping, plus % for specifiers.
sd_escape_env() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//%/%%}"
  printf '%s' "$s"
}

render_timer() {
  echo "# Generated by systemd-unit-gen.sh on $(date -u '+%Y-%m-%d')."
  echo "[Unit]"
  echo "Description=Schedule for ${DESC:-$NAME}"
  echo
  echo "[Timer]"
  echo "OnCalendar=$CALENDAR"
  # Catch up after downtime, and spread fleets so 200 hosts don't fire at once.
  echo "Persistent=true"
  echo "RandomizedDelaySec=5m"
  echo "AccuracySec=1m"
  echo
  echo "[Install]"
  echo "WantedBy=timers.target"
}

# --- output -------------------------------------------------------------------

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
render_service "$@" > "$TMP/$NAME.service"
[[ -n "$CALENDAR" ]] && render_timer > "$TMP/$NAME.timer"

rc=0
if command -v systemd-analyze >/dev/null 2>&1; then
  if [[ -n "$CALENDAR" ]] && ! systemd-analyze calendar "$CALENDAR" >/dev/null 2>&1; then
    echo "error: systemd-analyze rejects OnCalendar='$CALENDAR'" >&2
    exit 2
  fi
  # verify complains about missing binaries/users on a build box; report, don't block.
  if ! systemd-analyze verify "$TMP"/"$NAME".* >"$TMP/verify.log" 2>&1; then
    warn "systemd-analyze verify reported problems:"
    sed 's/^/  /' "$TMP/verify.log" >&2
    rc=1
  fi
else
  [[ -n "$CALENDAR" ]] && warn "systemd-analyze not found; OnCalendar expression not validated"
fi

units=("$NAME.service")
[[ -n "$CALENDAR" ]] && units+=("$NAME.timer")

copy_units() {
  local dest="$1" u
  for u in "${units[@]}"; do
    if [[ -e "$dest/$u" ]] && (( ! FORCE )); then
      # Ignore the dated header line so re-running on another day stays idempotent.
      if cmp -s <(tail -n +2 "$TMP/$u") <(tail -n +2 "$dest/$u"); then
        echo "unchanged: $dest/$u" >&2
        continue
      fi
      die "$dest/$u exists; use -f to overwrite"
    fi
    install -m 0644 "$TMP/$u" "$dest/$u"
    echo "wrote $dest/$u" >&2
  done
}

if (( INSTALL )); then
  [[ $EUID -eq 0 ]] || die "-i needs root"
  command -v systemctl >/dev/null || die "systemctl not found"
  if [[ -n "$RUN_USER" ]] && ! id "$RUN_USER" >/dev/null 2>&1; then
    die "user '$RUN_USER' does not exist; create it first (useradd --system $RUN_USER)"
  fi
  copy_units "$UNIT_DIR"
  systemctl daemon-reload
  if [[ -n "$CALENDAR" ]]; then
    systemctl enable --now "$NAME.timer"
    echo "enabled $NAME.timer; next run: $(systemctl list-timers "$NAME.timer" --no-legend 2>/dev/null | awk '{print $1, $2, $3}')" >&2
  else
    systemctl enable "$NAME.service"
    echo "enabled $NAME.service (not started; run: systemctl start $NAME)" >&2
  fi
elif [[ -n "$OUT_DIR" ]]; then
  mkdir -p "$OUT_DIR"
  copy_units "$OUT_DIR"
else
  for u in "${units[@]}"; do
    (( ${#units[@]} > 1 )) && echo "### $u"
    cat "$TMP/$u"
    (( ${#units[@]} > 1 )) && echo
  done
fi

exit "$rc"
