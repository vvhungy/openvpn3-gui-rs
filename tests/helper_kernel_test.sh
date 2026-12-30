#!/usr/bin/env bash
# Runs the helper's tests against the real kernel (helper/src/kernel_tests.rs), each in
# a private network namespace of its own. Needs no root and leaves the network of this
# machine alone.
set -euo pipefail
cd "$(dirname "$0")/.."

# In CI a test that can't run is a failure, or nobody would notice.
cannot_run() {
    if [[ -n "${CI:-}" ]]; then
        echo "FAILED: $1" >&2
        exit 1
    fi
    echo "SKIPPED: $1"
    exit 0
}

for tool in unshare nsenter /usr/sbin/ip /usr/sbin/nft; do
    command -v "$tool" >/dev/null || cannot_run "$tool is missing"
done
unshare -rn true 2>/dev/null || cannot_run "this system allows no private network without root"

OUTER_NETNS=$(readlink /proc/self/ns/net)
export OUTER_NETNS
export PATH="$PATH:/usr/sbin"

helper_tests() { cargo test --quiet -p openvpn3-killswitch-helper "$@"; }

tests=$(helper_tests kernel_tests -- --ignored --list | sed -n 's/: test$//p')
if [[ -z "$tests" ]]; then
    echo "FAILED: no kernel tests found" >&2
    exit 1
fi

failed=0
for test in $tests; do
    if output=$(unshare -rn cargo test --quiet -p openvpn3-killswitch-helper -- \
        --ignored --exact "$test" 2>&1); then
        echo "ok      $test"
    else
        echo "FAILED  $test"
        echo "$output"
        failed=1
    fi
done
[[ "$failed" -eq 0 ]] && echo "Helper kernel tests: $(wc -w <<<"$tests") passed"
exit "$failed"
