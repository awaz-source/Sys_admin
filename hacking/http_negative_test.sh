#!/usr/bin/env bash

# HTTP Negative Test Script
# -------------------------
# This script performs four simple checks against a web application:
#   1. A normal GET request should succeed.
#   2. A request for a missing page should be rejected.
#   3. The TRACE method should normally be disabled.
#   4. A made-up HTTP method should be rejected.
#
# Use this script only against a lab or system you are authorized to test.
# It does not send PUT, DELETE, passwords, payloads, or exploit code.
#
# Usage:
#   ./http_negative_test.sh http://127.0.0.1:8000
#
# Safe lab example:
#   python3 -m http.server 8000
#   ./http_negative_test.sh http://127.0.0.1:8000

# Exit immediately when an unset variable is used. This catches typing errors.
set -u

# Confirm that the user supplied exactly one argument: the target URL.
if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <http-or-https-url>"
    exit 2
fi

TARGET="$1"

# Only accept HTTP or HTTPS URLs. This prevents curl from using other protocols.
if [[ ! "$TARGET" =~ ^https?:// ]]; then
    echo "Error: URL must begin with http:// or https://"
    exit 2
fi

# curl sends the requests and returns only the HTTP status code.
if ! command -v curl >/dev/null 2>&1; then
    echo "Error: curl is required but is not installed."
    exit 2
fi

# Remove a trailing slash so paths can be added consistently below.
TARGET="${TARGET%/}"

# The process ID ($$) makes this path unlikely to exist on the server.
# A missing path is useful for checking how the application handles bad input.
MISSING_PATH="/negative-test-missing-$$"

PASS_COUNT=0
FAIL_COUNT=0

# This function runs one HTTP test.
# Arguments:
#   $1 = description shown to the user
#   $2 = HTTP method, such as GET or TRACE
#   $3 = path added to the target URL
#   $4 = regular expression containing acceptable status codes
run_test() {
    local DESCRIPTION="$1"
    local METHOD="$2"
    local PATH_TO_TEST="$3"
    local EXPECTED="$4"
    local STATUS

    # --silent hides the progress bar.
    # --show-error still displays connection problems.
    # --output /dev/null discards the response body.
    # --write-out prints only the HTTP status code.
    STATUS=$(curl --silent --show-error \
        --connect-timeout 5 --max-time 10 \
        --output /dev/null --write-out '%{http_code}' \
        --request "$METHOD" "$TARGET$PATH_TO_TEST")
    CURL_RESULT=$?

    # A curl failure means the test could not reach or read the server.
    if [[ $CURL_RESULT -ne 0 ]]; then
        printf '[ERROR] %-28s curl exit code %s\n' "$DESCRIPTION" "$CURL_RESULT"
        ((FAIL_COUNT++))
        return
    fi

    # =~ compares the returned status code with the allowed pattern.
    if [[ "$STATUS" =~ $EXPECTED ]]; then
        printf '[PASS]  %-28s HTTP %s\n' "$DESCRIPTION" "$STATUS"
        ((PASS_COUNT++))
    else
        printf '[FAIL]  %-28s HTTP %s\n' "$DESCRIPTION" "$STATUS"
        ((FAIL_COUNT++))
    fi
}

echo "Authorized HTTP negative tests for: $TARGET"
echo

# A normal page should usually return a 2xx success or 3xx redirect.
run_test "Normal GET request" "GET" "/" '^[23][0-9][0-9]$'

# A nonexistent page should normally return a 4xx client error.
run_test "Missing resource" "GET" "$MISSING_PATH" '^4[0-9][0-9]$'

# TRACE can echo request data, so 405 or 501 is the safer expected result.
run_test "TRACE method disabled" "TRACE" "/" '^(405|501)$'

# A fictional method checks whether unsupported input is rejected cleanly.
run_test "Unknown method rejected" "TESTMETHOD" "$MISSING_PATH" '^(400|405|501)$'

echo
echo "Summary: $PASS_COUNT passed, $FAIL_COUNT failed"
echo "Review failures manually because application behavior can vary."

# Return 1 when any test failed so the script can be used in test automation.
if [[ $FAIL_COUNT -gt 0 ]]; then
    exit 1
fi

exit 0
