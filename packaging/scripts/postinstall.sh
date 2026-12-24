#!/bin/sh
# Reload udev so the Flipper rule applies without a reboot. The socket unit is
# left disabled: the user turns it on, per session or per account.
# The reload needs a running udev daemon, which has a control socket. Without
# one (a container, or a chroot), the rule is read when udev next starts.
set -e
if command -v udevadm >/dev/null 2>&1 && [ -S /run/udev/control ]; then
    udevadm control --reload-rules
    udevadm trigger --subsystem-match=tty --action=change
fi
