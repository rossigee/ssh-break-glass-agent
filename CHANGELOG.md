# Changelog

## Unreleased

- Each operation opens the serial port, does its work and closes it. Nothing is
  cached, so an unplug, replug or use of the port by another program needs no restart.
- The Flipper is found by its USB identity when `-serial` is not given.
- Data hashes are logged as 64 hex characters in four groups of 16, the same
  layout the device shows, so they can be compared character by character.
- A signing request is refused if the device's key differs from the key the agent listed.
- Leftover text on the port, such as the firmware CLI banner, is skipped before a frame.
- Systemd socket activation is supported. `-socket` is still available for manual use.
- A socket that another agent is answering on is never replaced.
- `-version` prints the version.
- Errors name the likely cause: permission denied, port in use, or no reply from the device.
- Debian package for Ubuntu 26.04 (amd64 and arm64), with a systemd user socket and a udev rule.

### Fixed

- The user service failed to start with status 218 (CAPABILITIES) on a user manager without CAP_SETPCAP. `ProtectKernelModules=yes` and `ProtectClock=yes` make systemd drop CAP_SYS_MODULE and CAP_SYS_TIME from the bounding set, which that user manager refuses. The agent does neither, so both directives are removed.

## 0.1.0

- First public version: ssh-agent over USB serial to the Flipper Zero break-glass key.
