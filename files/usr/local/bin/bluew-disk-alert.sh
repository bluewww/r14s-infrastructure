#!/bin/bash
# Threshold percentage (e.g., 90%)
THRESHOLD=85
# Email address to receive alerts
EMAIL="bluew@r14s.ch"
# Partition to monitor
PARTITION="/"

USAGE=$(df "$PARTITION" | grep "$PARTITION" | awk '{ print $5 }' | sed 's/%//g')

if [ "$USAGE" -gt "$THRESHOLD" ]; then
    # Create the email body using a subshell
    {
        echo "Warning: Disk usage on $(hostname) has reached ${USAGE}%."
        echo ""
        echo "Full Disk Usage Report (df -h):"
        df -h
    } | mail -s "Disk Space Alert: $(hostname)" "$EMAIL"
fi
