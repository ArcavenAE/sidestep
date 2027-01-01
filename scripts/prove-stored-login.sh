#!/usr/bin/env bash
# Does a login stored by the earlier release still read with this build?
# The earlier build writes a made-up token, the new build reads it. This writes
# to the machine's own keyring, so it runs only on a throwaway GitHub runner.
set -euo pipefail

if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted ]]; then
  echo "refusing: this writes to the platform keyring and runs only on a GitHub-hosted runner" >&2
  exit 2
fi
usage="usage: $0 <old-sidestep> <new-sidestep> [<second-build-of-old, macOS>]"
[[ $# -ge 2 ]] || { echo "$usage" >&2; exit 2; }
old="$1" new="$2" old_again="${3:-}"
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

# macOS ties a keychain item to the program that wrote it. Use a fresh keychain
# with a known password as the default, so the item's partition list can be set.
if [[ "$(uname)" == Darwin ]]; then
  [[ -n "$old_again" ]] || { echo "$usage" >&2; exit 2; }
  keychain="$RUNNER_TEMP/proof.keychain-db" keychain_password=made-up-keychain-password
  security create-keychain -p "$keychain_password" "$keychain"
  security set-keychain-settings "$keychain"
  security unlock-keychain -p "$keychain_password" "$keychain"
  security list-keychains -d user -s "$keychain" login.keychain
  security default-keychain -d user -s "$keychain"
fi
cdhash() { codesign --display --verbose=3 "$1" 2>&1 | sed -n 's/^CDHash=//p'; }

out="$(limited "$new" auth status 2>&1)" && fail "a login exists before anything was stored: $out"

# The control: a second, different build of the OLD code reads what the first
# wrote, with no partition list set. It says what macOS does without this change.
if [[ "$(uname)" == Darwin ]]; then
  [[ "$(cdhash "$old")" != "$(cdhash "$old_again")" ]] || fail "the two old builds are the same program"
  limited "$old" auth login --token "$token"
  rc=0
  out="$(limited "$old_again" auth status 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 && "$out" == *"source: keyring"* ]]; then
    echo "CONTROL: a second build of the earlier code read the item."
  elif [[ "$rc" -gt 128 ]]; then
    echo "CONTROL: a second build of the earlier code was held for 60 seconds too."
  else
    echo "CONTROL: a second build of the earlier code did not read the item (status $rc): $out"
  fi
  security delete-generic-password -s sidestep -a default >/dev/null
fi

limited "$old" auth login --token "$token"
out="$(limited "$old" auth status 2>&1)" || fail "the earlier build cannot read what it wrote: $out"
[[ "$out" == *"source: keyring"* ]] || fail "the earlier build did not use the keyring: $out"

# One Apple team id puts every release in one partition. Without one, macOS
# uses each program's own hash, so name both builds on this one item.
if [[ "$(uname)" == Darwin ]]; then
  security set-generic-password-partition-list -s sidestep -a default \
    -S "cdhash:$(cdhash "$old"),cdhash:$(cdhash "$new")" -k "$keychain_password" "$keychain" >/dev/null
  echo "partition list set to the two builds' hashes"
fi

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
