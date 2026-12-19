#!/usr/bin/env bash

# Web Server Error Threshold Test
#
# Purpose:
#   Count HTTP 5xx responses in an Apache or Nginx access log and compare the
#   count with an allowed maximum. A sudden increase can indicate application
#   failure, a bad deployment, resource exhaustion, or hostile input.
#
# Usage:
#   ./web_server_error_threshold_test.sh ACCESS_LOG MAX_ERRORS
#
# Safe lab example:
#   cat > /tmp/access-lab.log <<'LOG'
#   127.0.0.1 - - [19/Dec/2026:09:00:00 -0500] "GET / HTTP/1.1" 200 12
#   127.0.0.1 - - [19/Dec/2026:09:01:00 -0500] "GET /api HTTP/1.1" 503 0
#   LOG
#   ./web_server_error_threshold_test.sh /tmp/access-lab.log 1
#
# Exit codes:
#   0 = the number of server errors is within the allowed threshold
#   1 = the number of server errors is above the threshold
#   2 = invalid input or the log could not be analyzed
#
# This script is defensive and reads only a local log file. Run it only on
# systems and logs you own or are authorized to inspect.

show_usage() {
    echo "Usage: $0 ACCESS_LOG MAX_ERRORS"
    echo "Example: $0 /var/log/nginx/access.log 10"
}

pass() {
    echo "[PASS] Server-error count is within the allowed threshold."
}

fail() {
    echo "[FAIL] Server-error count is above the allowed threshold."
}

if [[ $# -ne 2 ]]; then
    show_usage
    exit 2
fi

ACCESS_LOG="$1"
MAX_ERRORS="$2"

# The log must be a readable regular file. Testing readability first gives a
# clearer message than allowing awk to fail later.
if [[ ! -f "$ACCESS_LOG" || ! -r "$ACCESS_LOG" ]]; then
    echo "Error: cannot read access log: $ACCESS_LOG"
    exit 2
fi

# The threshold must be zero or a positive whole number. A value of zero is
# useful when a test environment should never return a server error.
if [[ ! "$MAX_ERRORS" =~ ^[0-9]+$ ]]; then
    echo "Error: MAX_ERRORS must be zero or a positive whole number."
    exit 2
fi

if ! command -v awk >/dev/null 2>&1; then
    echo "Error: awk is required but was not found."
    exit 2
fi

# In the common and combined access-log formats, field 9 is the HTTP status.
# awk checks that field for codes from 500 through 599, then prints the count.
# Examples include 500 Internal Server Error and 503 Service Unavailable.
ERROR_COUNT=$(awk '$9 ~ /^5[0-9][0-9]$/ { count++ } END { print count + 0 }' \
    "$ACCESS_LOG")
RESULT=$?

if [[ $RESULT -ne 0 ]]; then
    echo "Error: awk could not analyze the access log."
    exit 2
fi

echo "Web server error threshold test"
echo "Log file:        $ACCESS_LOG"
echo "5xx responses:   $ERROR_COUNT"
echo "Allowed maximum: $MAX_ERRORS"
echo

# -le means "less than or equal to." Matching the maximum is still a PASS;
# only a count above the written requirement is a failure.
if [[ $ERROR_COUNT -le $MAX_ERRORS ]]; then
    pass
    exit 0
fi

fail
echo "Review the matching requests and correlate them with application logs."
echo "Limitation: custom log formats may not store the status code in field 9."
exit 1
