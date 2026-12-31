#!/usr/bin/env bash
# Defensive Linux test: check three IPv4 settings for a non-routing host.
#
# Usage: bash ipv4_host_hardening_test.sh [SYSCTL_ROOT]
# Default root is /proc/sys. A fixture root lets you practice offline.
#
# Safe lab example (from the repository root):
#   lab=$(mktemp -d)
#   mkdir -p "$lab/net/ipv4/conf/all"
#   printf '0\n' > "$lab/net/ipv4/ip_forward"
#   printf '0\n' > "$lab/net/ipv4/conf/all/send_redirects"
#   printf '0\n' > "$lab/net/ipv4/conf/all/accept_source_route"
#   bash hacking/ipv4_host_hardening_test.sh "$lab"
#   # Set the fixture's ip_forward to 1 to see a policy failure.
#
# Run only on hosts or fixtures you are authorized to inspect. It never
# writes settings. Routers and container hosts may intentionally forward IP.
# The two global settings do not verify interface-specific settings.
# This checks current values, not persistence after reboot or packet behavior.
#
# Exit codes: 0 all match, 1 policy mismatch, 2 input or collection error.
# An error takes priority if the run also encounters a mismatch.

if [[ $# -gt 1 ]]; then
    printf 'Usage: bash %s [SYSCTL_ROOT]\n' "${0##*/}" >&2
    exit 2
fi

root=${1-/proc/sys}
if [[ ! -d "$root" ]]; then
    printf '[ERROR] SYSCTL_ROOT must be a directory.\n' >&2
    exit 2
fi

passed=0
failed=0
errors=0

check_zero() {
    local key=$1
    local file="$root/$key"
    local value

    # Bash reads one line directly from the kernel or fixture file.
    # Do not use file size to check procfs: virtual files can report zero bytes.
    if [[ ! -f "$file" || ! -r "$file" ]] ||
       ! IFS= read -r value < "$file"; then
        printf '[ERROR] Could not read %s.\n' "$key" >&2
        errors=$((errors + 1))
    elif [[ "$value" == 0 ]]; then
        printf '[PASS] %s is 0.\n' "$key"
        passed=$((passed + 1))
    elif [[ "$value" == 1 ]]; then
        printf '[FAIL] %s is 1; expected 0.\n' "$key"
        failed=$((failed + 1))
    else
        printf '[ERROR] %s did not contain a Boolean value.\n' "$key" >&2
        errors=$((errors + 1))
    fi
}

# ip_forward controls IPv4 forwarding. The other paths check the global
# controls for sending ICMP redirects and accepting source-routed packets.
check_zero net/ipv4/ip_forward
check_zero net/ipv4/conf/all/send_redirects
check_zero net/ipv4/conf/all/accept_source_route

printf 'Summary: %d passed, %d failed, %d errors.\n' "$passed" "$failed" "$errors"
if (( errors > 0 )); then
    exit 2
elif (( failed > 0 )); then
    exit 1
fi
exit 0
