#!/usr/bin/env bash
#
# helm-lint.sh - Lint Helm charts the way CI should: strict lint, render, schema
# validation and a chart version bump check for charts changed on a branch.
#
# Charts are found by Chart.yaml under the given paths (default: .). Vendored
# subcharts (CHART/charts/NAME) are linted as part of their parent, not on their own.
#
# Each chart is checked against its values sets: every ci/*-values.yaml if the
# chart has any (the chart-testing convention, so charts with required values can
# still be tested), otherwise the default values.yaml. Per values set:
#   1. helm lint --strict
#   2. helm template, piped to kubeconform when it is installed (CRDs without a
#      published schema are skipped, not failed)
#
# With -b REF only charts with changes since the merge base with REF are checked,
# and each of them must carry a higher Chart.yaml version than at the merge base.
# Forgetting that bump is the usual reason a chart change never reaches anyone.
#
# Usage:
#   helm-lint.sh [options] [PATH...]
#
# Options:
#   -b REF    only charts changed since merge-base(REF, HEAD); enforce version bump
#   -k VER    Kubernetes version to render and validate against (e.g. 1.30.0)
#   -s        require kubeconform; exit 2 if it is missing instead of skipping
#   -D        don't build chart dependencies (offline runs, vendored charts/)
#   -V        skip the version bump check even with -b
#   -h        show this help
#
# Examples:
#   helm-lint.sh charts/
#   helm-lint.sh -b origin/main -k 1.30.0 -s       # typical PR job
#   helm-lint.sh -D deploy/helm/api
#
# Under GitHub Actions failures are also emitted as ::error annotations on the
# chart's Chart.yaml.
#
# Exit codes: 0 all charts passed (or nothing to check), 1 at least one chart
# failed, 2 usage error or missing helm/git/kubeconform

set -euo pipefail

BASE_REF=""
KUBE_VERSION=""
REQUIRE_KUBECONFORM=false
BUILD_DEPS=true
CHECK_BUMP=true

usage() { sed -n '3,40p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
fatal() { echo "helm-lint: $*" >&2; exit 2; }

while getopts ":b:k:sDVh" opt; do
  case "$opt" in
    b) BASE_REF="$OPTARG" ;;
    k) KUBE_VERSION="${OPTARG#v}" ;;
    s) REQUIRE_KUBECONFORM=true ;;
    D) BUILD_DEPS=false ;;
    V) CHECK_BUMP=false ;;
    h) usage 0 ;;
    :) echo "helm-lint: -$OPTARG needs a value" >&2; usage 2 ;;
    *) echo "helm-lint: unknown option -$OPTARG" >&2; usage 2 ;;
  esac
done
shift $((OPTIND - 1))
ROOTS=("${@:-.}")

command -v helm >/dev/null || fatal "helm not found"
HAVE_KUBECONFORM=false
if command -v kubeconform >/dev/null; then
  HAVE_KUBECONFORM=true
elif $REQUIRE_KUBECONFORM; then
  fatal "kubeconform not found (-s given)"
fi

for r in "${ROOTS[@]}"; do
  [[ -d "$r" ]] || fatal "not a directory: $r"
done

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# --- chart discovery ---------------------------------------------------------

is_subchart() {
  local parent
  parent=$(dirname "$1")
  [[ "$(basename "$parent")" == charts && -f "$(dirname "$parent")/Chart.yaml" ]]
}

mapfile -t ALL_CHARTS < <(
  find "${ROOTS[@]}" -name Chart.yaml -not -path '*/.git/*' -print 2>/dev/null \
    | sed -e 's#/Chart.yaml$##' -e 's#^\./##' -e 's#//*#/#g' | sort -u
)

CHARTS=()
for c in "${ALL_CHARTS[@]}"; do
  is_subchart "$c" || CHARTS+=("$c")
done

MERGE_BASE=""
if [[ -n "$BASE_REF" ]]; then
  command -v git >/dev/null || fatal "git not found (needed for -b)"
  git rev-parse --verify --quiet "$BASE_REF^{commit}" >/dev/null \
    || fatal "unknown ref '$BASE_REF' (shallow clone? fetch it with fetch-depth: 0)"
  MERGE_BASE=$(git merge-base "$BASE_REF" HEAD) || fatal "no merge base between $BASE_REF and HEAD"

  # Against the working tree (plus untracked files), so uncommitted work counts
  # when run locally before pushing.
  mapfile -t CHANGED < <(
    git diff --name-only --relative "$MERGE_BASE"
    git ls-files --others --exclude-standard
  )
  changed_charts=()
  for c in "${CHARTS[@]}"; do
    for f in "${CHANGED[@]}"; do
      if [[ "$f" == "$c/"* ]]; then changed_charts+=("$c"); break; fi
    done
  done
  CHARTS=("${changed_charts[@]}")
fi

if [[ ${#CHARTS[@]} -eq 0 ]]; then
  echo "helm-lint: no charts to check${BASE_REF:+ (nothing changed since $BASE_REF)}"
  exit 0
fi

# --- helpers -----------------------------------------------------------------

chart_field() {  # chart_field FIELD < Chart.yaml
  sed -n "s/^$1:[[:space:]]*//p" | head -n1 | sed -e 's/[[:space:]]*#.*$//' -e "s/^[\"']//" -e "s/[\"']$//"
}

# True if $2 is a strictly higher semver than $1. Handles the release-after-
# prerelease case (1.2.0-rc.1 -> 1.2.0) that plain sort -V gets backwards.
version_gt() {
  local old="$1" new="$2" old_core="${1%%-*}" new_core="${2%%-*}"
  [[ "$old" == "$new" ]] && return 1
  if [[ "$old_core" == "$new_core" ]]; then
    [[ "$old" == *-* && "$new" != *-* ]] && return 0
    [[ "$old" != *-* && "$new" == *-* ]] && return 1
  else
    old="$old_core"; new="$new_core"
  fi
  [[ "$(printf '%s\n%s\n' "$old" "$new" | sort -V | tail -n1)" == "$new" ]]
}

ADDED_REPOS=""
add_dep_repos() {
  local chart="$1" url name added=false
  while read -r url; do
    [[ "$url" == http://* || "$url" == https://* ]] || continue   # oci:// and file:// need no repo
    [[ " $ADDED_REPOS " == *" $url "* ]] && continue
    name="hl-$(printf '%s' "$url" | cksum | cut -d' ' -f1)"
    helm repo add --force-update "$name" "$url" >/dev/null
    ADDED_REPOS+=" $url"
    added=true
  done < <(sed -n 's/^[[:space:]-]*repository:[[:space:]]*//p' "$chart/Chart.yaml" | tr -d "\"'")
  if $added; then helm repo update >/dev/null; fi
}

annotate() {  # annotate CHART MESSAGE
  if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    echo "::error file=$1/Chart.yaml,title=helm-lint::$2"
  fi
}

# --- checks ------------------------------------------------------------------

FAILED=()

check_chart() {
  local chart="$1" log="$WORK/$(echo "$1" | tr '/' '_').log" problems=()
  local name version
  name=$(chart_field name < "$chart/Chart.yaml")
  version=$(chart_field version < "$chart/Chart.yaml")
  : > "$log"

  if [[ -n "$MERGE_BASE" ]] && $CHECK_BUMP; then
    local old
    if old=$(git show "$MERGE_BASE:./$chart/Chart.yaml" 2>/dev/null | chart_field version); then
      if [[ -z "$old" ]]; then
        :   # new chart, nothing to compare with
      elif [[ "$old" == "$version" ]]; then
        problems+=("version not bumped ($version)")
      elif ! version_gt "$old" "$version"; then
        problems+=("version went backwards ($old -> $version)")
      fi
    fi
  fi

  if $BUILD_DEPS && grep -q '^dependencies:' "$chart/Chart.yaml"; then
    add_dep_repos "$chart" >>"$log" 2>&1 || true
    if ! helm dependency build "$chart" >>"$log" 2>&1; then
      problems+=("dependency build failed")
    fi
  fi

  local values_sets=()
  shopt -s nullglob
  values_sets=("$chart"/ci/*-values.yaml "$chart"/ci/*-values.yml)
  shopt -u nullglob
  [[ ${#values_sets[@]} -eq 0 ]] && values_sets=("")

  local v label vargs tmpl_args
  for v in "${values_sets[@]}"; do
    label="${v:+$(basename "$v")}"; label="${label:-defaults}"
    vargs=(); [[ -n "$v" ]] && vargs=(-f "$v")

    echo "--- helm lint [$label]" >>"$log"
    if ! helm lint --strict "$chart" "${vargs[@]}" >>"$log" 2>&1; then
      problems+=("lint failed [$label]")
      continue   # rendering a chart that doesn't lint only repeats the error
    fi

    tmpl_args=(template lint-release "$chart" --namespace default "${vargs[@]}")
    [[ -n "$KUBE_VERSION" ]] && tmpl_args+=(--kube-version "$KUBE_VERSION")
    echo "--- helm template [$label]" >>"$log"
    if ! helm "${tmpl_args[@]}" >"$WORK/rendered.yaml" 2>>"$log"; then
      problems+=("template failed [$label]")
      continue
    fi

    if $HAVE_KUBECONFORM; then
      local kc_args=(-strict -summary -ignore-missing-schemas)
      [[ -n "$KUBE_VERSION" ]] && kc_args+=(-kubernetes-version "$KUBE_VERSION")
      echo "--- kubeconform [$label]" >>"$log"
      if ! kubeconform "${kc_args[@]}" <"$WORK/rendered.yaml" >>"$log" 2>&1; then
        problems+=("schema validation failed [$label]")
      fi
    fi
  done

  if [[ ${#problems[@]} -eq 0 ]]; then
    printf 'PASS  %-40s %s\n' "$chart" "${name:-?} ${version:-?} (${#values_sets[@]} values set(s))"
    return 0
  fi

  local joined
  joined=$(IFS=';'; echo "${problems[*]}" | sed 's/;/; /g')
  printf 'FAIL  %-40s %s\n' "$chart" "$joined"
  sed 's/^/      | /' "$log"
  annotate "$chart" "$joined"
  FAILED+=("$chart")
}

$HAVE_KUBECONFORM || echo "helm-lint: kubeconform not installed, skipping schema validation" >&2
[[ -n "$MERGE_BASE" ]] && echo "helm-lint: checking charts changed since ${MERGE_BASE:0:12} ($BASE_REF)"

for c in "${CHARTS[@]}"; do
  check_chart "$c"
done

echo
echo "helm-lint: ${#CHARTS[@]} chart(s) checked, ${#FAILED[@]} failed"
[[ ${#FAILED[@]} -eq 0 ]] || exit 1
