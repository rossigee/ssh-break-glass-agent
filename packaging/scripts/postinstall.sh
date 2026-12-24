#!/bin/sh
# Reload udev so the Flipper rule applies without a reboot. The socket unit is
# left disabled: the user turns it on, per session or per account.
set -e
if command -v udevadm >/dev/null 2>&1; then
    udevadm control --reload-rules
    udevadm trigger --subsystem-match=tty --action=change
fi
