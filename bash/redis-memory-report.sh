#!/usr/bin/env bash
#
# redis-memory-report.sh - Memory health report for a Redis (or Valkey) instance.
#
# Answers the questions you have during a "Redis is full" page: how close are we
# to maxmemory, will writes start failing or will keys get evicted, is the RSS
# real data or fragmentation, and which key prefixes are eating the space.
#
# Usage:
#   redis-memory-report.sh [-H HOST] [-p PORT] [--tls] [-n DB] [-w PCT] [-c PCT]
#                          [-f RATIO] [-k N] [-s SAMPLE] [-m PATTERN]
#
#   -H HOST      Redis host (default: 127.0.0.1)
#   -p PORT      Redis port (default: 6379)
#   --tls        connect with TLS (extra redis-cli flags via $REDIS_CLI_OPTS)
#   -n DB        database to sample keys from (default: 0)
#   -w PCT       warn when used memory >= PCT of maxmemory (default: 80)
#   -c PCT       critical when used memory >= PCT of maxmemory (default: 90)
#   -f RATIO     warn when fragmentation ratio >= RATIO (default: 1.5);
#                ignored below 100 MiB used, where the ratio is meaningless
#   -k N         show the top N key prefixes by sampled memory (default: 0, off)
#   -s SAMPLE    keys to sample with SCAN for the prefix breakdown (default: 5000)
#   -m PATTERN   only sample keys matching PATTERN (default: *)
#   -h           show this help
#
# The password is read from $REDISCLI_AUTH (and the user from $REDIS_USER) so it
# never shows up in ps output or shell history.
#
# Examples:
#   redis-memory-report.sh
#   REDISCLI_AUTH=... redis-memory-report.sh -H cache.example.com --tls -k 15
#   redis-memory-report.sh -k 20 -s 20000 -m 'session:*'    # from a replica, ideally
#
# Key sampling uses SCAN and MEMORY USAGE, which are safe on production but not
# free; point it at a replica for large samples.
#
# Exit codes: 0 OK, 1 warning, 2 critical / unreachable / bad usage.

set -euo pipefail

HOST="127.0.0.1"
PORT=6379
DB=0
WARN_PCT=80
CRIT_PCT=90
FRAG_WARN="1.5"
TOP=0
SAMPLE=5000
PATTERN="*"
TLS=0

usage() {
  sed -n '3,37p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

die() { echo "error: $*" >&2; exit 2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    -H) HOST="${2:?}"; shift 2 ;;
    -p) PORT="${2:?}"; shift 2 ;;
    -n) DB="${2:?}"; shift 2 ;;
    -w) WARN_PCT="${2:?}"; shift 2 ;;
    -c) CRIT_PCT="${2:?}"; shift 2 ;;
    -f) FRAG_WARN="${2:?}"; shift 2 ;;
    -k) TOP="${2:?}"; shift 2 ;;
    -s) SAMPLE="${2:?}"; shift 2 ;;
    -m) PATTERN="${2:?}"; shift 2 ;;
    --tls) TLS=1; shift ;;
    -h|--help) usage ;;
    *) echo "unknown option: $1" >&2; usage ;;
  esac
done

for v in PORT DB WARN_PCT CRIT_PCT TOP SAMPLE; do
  [[ "${!v}" =~ ^[0-9]+$ ]] || die "$v must be a non-negative integer"
done
[[ "$FRAG_WARN" =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "-f must be a number"
(( WARN_PCT < CRIT_PCT )) || die "-w must be lower than -c"
command -v redis-cli >/dev/null || die "redis-cli not found in PATH"

CLI=(redis-cli -h "$HOST" -p "$PORT" -n "$DB" --no-auth-warning)
[[ -n "${REDIS_USER:-}" ]] && CLI+=(--user "$REDIS_USER")
(( TLS )) && CLI+=(--tls)
# shellcheck disable=SC2206  # intentional word splitting of extra flags
[[ -n "${REDIS_CLI_OPTS:-}" ]] && CLI+=($REDIS_CLI_OPTS)

rcli() { "${CLI[@]}" "$@"; }

human() {
  awk -v b="$1" 'BEGIN {
    split("B KiB MiB GiB TiB", u, " "); i = 1
    while (b >= 1024 && i < 5) { b /= 1024; i++ }
    printf (i == 1 ? "%d %s" : "%.1f %s"), b, u[i]
  }'
}

# INFO comes back as "key:value\r\n"; load the fields we care about into a map.
declare -A I
load_info() {
  local raw
  raw=$(rcli INFO "$1" 2>&1) || die "cannot query $HOST:$PORT: $raw"
  [[ "$raw" == *"NOAUTH"* || "$raw" == *"WRONGPASS"* ]] && die "authentication failed for $HOST:$PORT"
  [[ "$raw" == ERR* ]] && die "INFO $1 failed: $raw"
  while IFS=: read -r k v; do
    [[ -z "$k" || "$k" == \#* ]] && continue
    I["$k"]="${v%$'\r'}"
  done <<< "$raw"
}

load_info memory
load_info stats
load_info keyspace
[[ -n "${I[used_memory]:-}" ]] || die "unexpected INFO output from $HOST:$PORT (is this Redis?)"

used=${I[used_memory]}
rss=${I[used_memory_rss]:-0}
peak=${I[used_memory_peak]:-0}
maxmem=${I[maxmemory]:-0}
policy=${I[maxmemory_policy]:-unknown}
frag=${I[mem_fragmentation_ratio]:-0}
sysmem=${I[total_system_memory]:-0}
evicted=${I[evicted_keys]:-0}
rejected=${I[total_error_replies]:-}

status=0
findings=()
flag() { # level message
  findings+=("$(printf '%-4s %s' "$1" "$2")")
  case "$1" in
    CRIT) status=2 ;;
    WARN) (( status < 1 )) && status=1 ;;
  esac
  return 0
}

if (( maxmem > 0 )); then
  limit=$maxmem; limit_src="maxmemory"
else
  limit=$sysmem; limit_src="system memory (no maxmemory set)"
  flag WARN "maxmemory is not set; Redis will grow until the OOM killer stops it"
fi

pct=0
(( limit > 0 )) && pct=$(( used * 100 / limit ))

if (( limit > 0 )); then
  if (( pct >= CRIT_PCT )); then
    flag CRIT "used memory at ${pct}% of $limit_src"
  elif (( pct >= WARN_PCT )); then
    flag WARN "used memory at ${pct}% of $limit_src"
  fi
fi

# The policy matters more than the percentage: at 95% with allkeys-lru you lose
# cold cache entries, at 95% with noeviction your writes start failing.
total_keys=0 total_expires=0
for k in "${!I[@]}"; do
  [[ "$k" =~ ^db[0-9]+$ ]] || continue
  [[ "${I[$k]}" =~ keys=([0-9]+),expires=([0-9]+) ]] || continue
  total_keys=$(( total_keys + BASH_REMATCH[1] ))
  total_expires=$(( total_expires + BASH_REMATCH[2] ))
done

if (( maxmem > 0 && pct >= WARN_PCT )); then
  case "$policy" in
    noeviction)
      flag CRIT "policy is noeviction: writes will fail with OOM errors once the limit is hit" ;;
    volatile-*)
      if (( total_keys > 0 && total_expires * 100 / total_keys < 10 )); then
        flag CRIT "policy $policy but only $total_expires of $total_keys keys have a TTL; little is evictable"
      fi ;;
  esac
fi

(( evicted > 0 )) && flag WARN "$evicted keys evicted since restart (stats reset with CONFIG RESETSTAT)"

if awk -v f="$frag" -v w="$FRAG_WARN" -v u="$used" 'BEGIN { exit !(f >= w && u >= 104857600) }'; then
  hint="consider activedefrag yes"
  [[ "${I[active_defrag_running]:-0}" != "0" ]] && hint="active defrag is running"
  flag WARN "fragmentation ratio $frag (RSS $(human "$rss") vs data $(human "$used")); $hint"
fi
if awk -v f="$frag" -v u="$used" 'BEGIN { exit !(f > 0 && f < 1 && u >= 104857600) }'; then
  flag WARN "fragmentation ratio $frag < 1: part of the dataset is swapped out"
fi

printf 'Redis memory report: %s:%s  (%s)\n\n' "$HOST" "$PORT" "$(date '+%Y-%m-%d %H:%M:%S')"
printf '  %-22s %s\n' \
  "used memory"   "$(human "$used")" \
  "peak"          "$(human "$peak")" \
  "rss"           "$(human "$rss")" \
  "fragmentation" "$frag" \
  "limit"         "$( (( limit > 0 )) && echo "$(human "$limit") ($limit_src)" || echo "unknown")" \
  "usage"         "${pct}%" \
  "eviction policy" "$policy" \
  "keys / with ttl" "$total_keys / $total_expires" \
  "evicted keys"  "$evicted"
[[ -n "$rejected" ]] && printf '  %-22s %s\n' "error replies" "$rejected"
[[ -n "${I[used_memory_dataset_perc]:-}" ]] && \
  printf '  %-22s %s\n' "dataset share" "${I[used_memory_dataset_perc]} (rest is overhead: buffers, replication backlog, lua)"

if (( TOP > 0 )); then
  echo
  printf "Top %d key prefixes in db%d (sample of up to %d keys matching '%s'):\n" "$TOP" "$DB" "$SAMPLE" "$PATTERN"

  # Keys go back through redis-cli's line parser, so quote them. Keys with
  # embedded newlines can't survive --scan output anyway and are skipped.
  keys_file=$(mktemp) && trap 'rm -f "$keys_file"' EXIT
  rcli --scan --pattern "$PATTERN" 2>/dev/null | head -n "$SAMPLE" > "$keys_file" || true
  sampled=$(wc -l < "$keys_file")

  if (( sampled == 0 )); then
    echo "  no keys matched"
  else
    sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/^/MEMORY USAGE "/' -e 's/$/" SAMPLES 0/' "$keys_file" \
      | rcli 2>/dev/null \
      | paste -d $'\t' "$keys_file" - \
      | awk -F'\t' '
          $2 ~ /^[0-9]+$/ {
            # Collapse ID-like segments so "user:1234:profile" groups with its
            # siblings; if nothing looked like an ID, wildcard the last segment.
            n = split($1, seg, ":")
            if (n == 1) { p = "(no prefix)" }
            else {
              hit = 0
              for (i = 1; i <= n; i++)
                if (seg[i] ~ /[0-9]/ || length(seg[i]) >= 20) { seg[i] = "*"; hit = 1 }
              if (!hit) seg[n] = "*"
              p = seg[1]
              for (i = 2; i <= n; i++) p = p ":" seg[i]
            }
            bytes[p] += $2; count[p]++
          }
          END { for (p in bytes) printf "%d\t%d\t%s\n", bytes[p], count[p], p }' \
      | sort -t $'\t' -k1,1nr | head -n "$TOP" \
      | while IFS=$'\t' read -r b c p; do
          printf '  %12s  %8d keys  %s\n' "$(human "$b")" "$c" "$p"
        done
    db_keys=0
    [[ "${I[db$DB]:-}" =~ keys=([0-9]+) ]] && db_keys=${BASH_REMATCH[1]}
    if (( sampled < db_keys )); then
      echo "  (sampled $sampled of $db_keys keys; read these as proportions, not totals)"
    fi
  fi
fi

echo
if (( ${#findings[@]} == 0 )); then
  echo "OK   no memory issues found"
else
  printf '%s\n' "${findings[@]}"
fi

exit "$status"
