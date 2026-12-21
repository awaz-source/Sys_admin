#!/usr/bin/env bash

# Service Banner Expectation Test
#
# Purpose:
#   Connect to one authorized TCP service and verify that its first text line
#   contains an expected value. Test engineers can use banners to confirm that
#   the intended service or lab version is listening on a port.
#
# Usage:
#   ./service_banner_expectation_test.sh HOST PORT EXPECTED_TEXT
#
# Safe lab example (run these commands in two terminals):
#   Terminal 1: printf 'LAB-SERVICE 1.0\n' | nc -l 127.0.0.1 9000
#   Terminal 2: ./service_banner_expectation_test.sh 127.0.0.1 9000 LAB-SERVICE
#
# Only connect to systems you own or have explicit permission to test. This
# script makes one connection; it does not scan port ranges or exploit services.
# Banners can be hidden or changed, so a match does not prove a service is safe.

show_usage() {
    echo "Usage: $0 HOST PORT EXPECTED_TEXT"
    echo "Example: $0 127.0.0.1 9000 LAB-SERVICE"
}

pass() {
    echo "[PASS] The service banner contains the expected text."
}

fail() {
    echo "[FAIL] The service banner does not contain the expected text."
}

if [[ $# -ne 3 ]]; then
    show_usage
    exit 2
fi

HOST="$1"
PORT="$2"
EXPECTED_TEXT="$3"

# Keep the target format simple and predictable: a hostname or IPv4 address.
# IPv6 literals are not accepted by this learning script.
if [[ ! "$HOST" =~ ^[A-Za-z0-9.-]+$ ]]; then
    echo "Error: HOST must be a hostname or IPv4 address."
    exit 2
fi

# TCP ports range from 1 through 65535. First verify that the argument contains
# digits only, then compare its numeric value with the valid range.
if [[ ! "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
    echo "Error: PORT must be a number from 1 through 65535."
    exit 2
fi

if [[ -z "$EXPECTED_TEXT" ]]; then
    echo "Error: EXPECTED_TEXT cannot be empty."
    exit 2
fi

echo "Authorized service-banner test"
echo "Target:   $HOST:$PORT"
echo "Expected: $EXPECTED_TEXT"
echo

# Bash provides /dev/tcp/HOST/PORT as a special connection path. File
# descriptor 3 lets the script read from and write to that single connection.
# No external scanning utility is required.
exec 3<>"/dev/tcp/$HOST/$PORT" 2>/dev/null
RESULT=$?

if [[ $RESULT -ne 0 ]]; then
    echo "[ERROR] Could not connect to $HOST:$PORT."
    exit 2
fi

# `read -t 3` waits no more than three seconds for the service's first line.
# -r prevents backslashes in the banner from being treated as escape characters.
BANNER=""
read -r -t 3 BANNER <&3
RESULT=$?

# Close both sides of descriptor 3 as soon as the test is finished reading.
exec 3<&-
exec 3>&-

if [[ $RESULT -ne 0 ]]; then
    echo "[ERROR] Connected, but no complete banner line arrived in 3 seconds."
    exit 2
fi

echo "Received: $BANNER"

# *TEXT* performs a simple substring match. It is easier to study than a
# regular expression and works well for a product name or approved lab label.
if [[ "$BANNER" == *"$EXPECTED_TEXT"* ]]; then
    pass
    exit 0
fi

fail
echo "Confirm that the correct service and version are bound to this port."
exit 1
