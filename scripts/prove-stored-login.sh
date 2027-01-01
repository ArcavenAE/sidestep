#!/usr/bin/env bash
# Does a login stored by the earlier release still read with this build?
# The earlier build writes a made-up token, the new build reads it. This writes
# to the machine's own keyring, so it runs only on a throwaway GitHub runner.
set -euo pipefail

if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted ]]; then
  echo "refusing: this writes to the platform keyring and runs only on a GitHub-hosted runner" >&2
  exit 2
fi
[[ $# -eq 2 ]] || { echo "usage: $0 <old-sidestep> <new-sidestep>" >&2; exit 2; }
old="$1" new="$2"
token=made-up-token-for-ci
export SIDESTEP_CONFIG=/nonexistent/sidestep.toml
unset SIDESTEP_API_TOKEN SIDESTEP_KEYRING

# limited <command...>: stop it after 60 seconds, so a keychain dialog cannot
# hang the job. A stopped command returns a status above 128.
limited() {
  "$@" &
  local pid=$! rc=0
  (sleep 60 && kill -TERM "$pid") >/dev/null 2>&1 &
  local watchdog=$!
  wait "$pid" || rc=$?
  kill "$watchdog" >/dev/null 2>&1 || true
  return "$rc"
}
fail() { echo "::error::$*"; exit 1; }
attributes() { security find-generic-password -s sidestep -a default | grep -E '^keychain:|"(svce|acct)"'; }

out="$(limited "$new" auth status 2>&1)" && fail "a login exists before anything was stored: $out"
limited "$old" auth login --token "$token"
out="$(limited "$old" auth status 2>&1)" || fail "the earlier build cannot read what it wrote: $out"
[[ "$out" == *"source: keyring"* ]] || fail "the earlier build did not use the keyring: $out"

rc=0
out="$(limited "$new" auth status 2>&1)" || rc=$?
if [[ "$rc" -eq 0 && "$out" == *"source: keyring, length: ${#token} bytes"* ]]; then
  echo "SHOWN: this build reads the login the earlier build stored."
  limited "$new" auth logout
  out="$(limited "$new" auth status 2>&1)" && fail "still signed in after logout: $out"
  [[ "$out" == *"sign in again"* ]] || fail "a missing login does not say to sign in again: $out"
  echo "SHOWN: with no stored login, it says to sign in again."
elif [[ "$rc" -gt 128 && "$(uname)" == Darwin ]]; then
  # macOS ties an item to the program that wrote it, and another unsigned
  # program may be held at a dialog. Compare where each build puts the item.
  before="$(attributes)" || fail "the earlier build's item is not there"
  security delete-generic-password -s sidestep -a default >/dev/null
  limited "$new" auth login --token "$token"
  after="$(attributes)" || fail "this build wrote no item under the same service and account"
  [[ "$before" == "$after" ]] || fail "the two items differ: $before / $after"
  echo "::warning::NOT SHOWN: reading the earlier item was held for 60 seconds. Shown only: both builds use the same keychain, service and account."
else
  fail "this build did not read the stored login (status $rc): $out"
fi
