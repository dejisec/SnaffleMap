#!/usr/bin/env bash
# Every check CI runs, except building the wheel.
#
#   scripts/check.sh              all parts, in parallel
#   scripts/check.sh lint js      only these
#
#   lint   ruff format, ruff check, pyright
#   js     syntax of the report's modules, then its node tests
#   test   pytest (its browser tests need node; without it they are skipped)
#
# UV_FLAGS replaces the flags of `uv run` (default: --locked), e.g. for the
# lowest supported dependencies:
#   UV_FLAGS="--isolated --python 3.12 --resolution lowest-direct" scripts/check.sh test
set -u
cd "$(dirname "$0")/.." || exit 1
read -ra uv_flags <<<"${UV_FLAGS:---locked}"
run() { uv run "${uv_flags[@]}" "$@"; }

check_lint() {
  local bad=0
  run ruff format --check . || bad=1
  run ruff check . || bad=1
  run pyright snafflemap || bad=1
  return $bad
}

check_js() {
  local bad=0 module
  for module in snafflemap/templates/report/js/*.js; do
    node --check "$module" || bad=1
  done
  # Given a directory, some node versions run nothing and pass.
  node --test tests/js/*.test.js || bad=1
  return $bad
}

check_test() { run pytest; }

parts=("$@")
[ ${#parts[@]} -gt 0 ] || parts=(lint js test)
for part in "${parts[@]}"; do
  case "$part" in
    lint | js | test) ;;
    *) echo "unknown part '$part': use lint, js or test" >&2; exit 2 ;;
  esac
done

# Printed whole, so the parts' output does not mix.
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
trap 'kill $(jobs -p) 2>/dev/null; exit 130' INT TERM
pids=()
for i in "${!parts[@]}"; do
  "check_${parts[$i]}" >"$out/$i" 2>&1 &
  pids+=($!)
done
failed=()
for i in "${!parts[@]}"; do
  wait "${pids[$i]}" || failed+=("${parts[$i]}")
  echo "== ${parts[$i]}"
  cat "$out/$i"
done
if [ ${#failed[@]} -gt 0 ]; then
  echo "FAILED: ${failed[*]}"
  exit 1
fi
echo "ok: ${parts[*]}"
