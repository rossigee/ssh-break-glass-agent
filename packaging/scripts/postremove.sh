#!/bin/sh
# Drop the Flipper udev rule on removal, as postinstall picked it up.
set -e
if command -v udevadm >/dev/null 2>&1; then
    udevadm control --reload-rules
fi
