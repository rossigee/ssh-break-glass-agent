#!/bin/sh
# Drop the Flipper udev rule on removal, as postinstall picked it up.
# Reload only when a udev daemon is running; see postinstall.sh.
set -e
if command -v udevadm >/dev/null 2>&1 && [ -S /run/udev/control ]; then
    udevadm control --reload-rules
fi
