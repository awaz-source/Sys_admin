#!/usr/bin/env bash

# Network Service Result Test
# ---------------------------
# Performs three basic checks against one authorized lab host:
#   1. Can the hostname or IP address be resolved?
#   2. Does the host answer an ICMP ping?
#   3. Can a TCP connection be made to the expected service port?
#
# Usage:
#   ./network_service_result_test.sh <host> <tcp-port>
#
# Safe lab example:
#   python3 -m http.server 8000
#   ./network_service_result_test.sh 127.0.0.1 8000
#
# Only test systems you own or have explicit permission to test.
# Exit codes: 0 = all tests passed, 1 = one or more failed, 2 = script error.

set -u

# These counters are updated by the pass_test and fail_test functions.
PASSED=0
FAILED=0

# A function avoids repeating the same output and counter code after every test.
pass_test() {
    echo "[PASS] $1"
    ((PASSED++))
}

fail_test() {
    echo "[FAIL] $1"
    ((FAILED++))
}

# The script requires a target host and one expected TCP port.
if [[ $# -ne 2 ]]; then
    echo "Usage: $0 <host> <tcp-port>"
    exit 2
fi

TARGET="$1"
PORT="$2"

# Reject a target beginning with a dash so it cannot be treated as an option.
if [[ -z "$TARGET" || "$TARGET" == -* ]]; then
    echo "Error: invalid target host."
    exit 2
fi

# Confirm the port is numeric and inside the valid TCP port range.
if [[ ! "$PORT" =~ ^[0-9]+$ ]] || ((PORT < 1 || PORT > 65535)); then
    echo "Error: port must be a number from 1 through 65535."
    exit 2
fi

# getent performs name resolution, ping checks ICMP, and nc tests the TCP port.
for COMMAND in getent ping nc; do
    if ! command -v "$COMMAND" >/dev/null 2>&1; then
        echo "Error: required command is missing: $COMMAND"
        exit 2
    fi
done

echo "Network service test"
echo "Target: $TARGET"
echo "Expected TCP port: $PORT"
echo

# TEST 1: NAME RESOLUTION
# Output is redirected because this test only needs the command's exit code.
# /dev/null does not prove success. The value stored in RESULT proves whether
# getent succeeded: 0 means success and a nonzero value means failure.
getent hosts "$TARGET" >/dev/null 2>&1
RESULT=$?

if [[ $RESULT -eq 0 ]]; then
    pass_test "Target resolves through the system name service."
else
    fail_test "Target could not be resolved (getent exit code $RESULT)."
fi

# TEST 2: ICMP REACHABILITY
# -c 2 sends two packets. -W 2 waits up to two seconds for each response.
# Some firewalls block ping, so a failure does not always mean the host is down.
ping -c 2 -W 2 -- "$TARGET" >/dev/null 2>&1
RESULT=$?

if [[ $RESULT -eq 0 ]]; then
    pass_test "Target responded to ping."
else
    fail_test "Target did not answer ping (ping exit code $RESULT)."
fi

# TEST 3: EXPECTED TCP SERVICE
# nc means netcat. -z checks the port without sending application data.
# -w 3 limits the wait to three seconds so the test does not hang.
nc -z -w 3 "$TARGET" "$PORT" >/dev/null 2>&1
RESULT=$?

if [[ $RESULT -eq 0 ]]; then
    pass_test "TCP port $PORT accepted a connection."
else
    fail_test "TCP port $PORT was unreachable or closed (nc exit code $RESULT)."
fi

echo
echo "Summary: $PASSED passed, $FAILED failed"
echo "Interpret ping and port failures with firewall policy and routing in mind."

# Returning 1 makes the result usable by another script or a CI test job.
if [[ $FAILED -gt 0 ]]; then
    exit 1
fi

exit 0
