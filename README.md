# ssh-break-glass-agent

Host-side ssh-agent for the offline break-glass SSH key on a Flipper Zero.

The agent lists the device's Ed25519 key to `ssh`. When `ssh` needs a
signature, the agent sends the data to the device over USB serial. The device
shows the SHA256 of the data, and signs only after a button press on the
device. The signature goes back to `ssh`. The private key never leaves the
device.

## Install (Ubuntu 26.04)

Download the package for your architecture (`amd64` or `arm64`) and its
`SHA256SUMS` from the latest release, then check and install it:

    sha256sum --ignore-missing -c SHA256SUMS
    sudo apt install ./ssh-break-glass-agent_<version>_<arch>.deb

The package installs:

- `/usr/bin/ssh-break-glass-agent`
- a systemd user socket and service, `ssh-break-glass-agent.socket` and `.service`
- a udev rule that gives the logged-in user access to the Flipper's serial port,
  with no `dialout` membership needed
- the man page, `man ssh-break-glass-agent`

Nothing is enabled or started by the package. You turn the agent on yourself:

    systemctl --user enable --now ssh-break-glass-agent.socket

## Use

1. On the Flipper, open the break-glass app and choose **Sign over USB**. It
   shows "Waiting for requests" once a host is connected.
2. In a shell, point `ssh` at the agent:

       export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/ssh-break-glass-agent.sock"
       ssh-add -L
       ssh user@host

3. When `ssh` asks, the Flipper shows the approval screen. Compare the hash on
   the device with the `signing request` line in the agent's log:

       journalctl --user -u ssh-break-glass-agent -n 5

   The hash is 64 hex characters, shown in four lines of 16 on the device and
   in four groups of 16 in the log. If they differ, press Back. If they match,
   press OK. The device waits 30 seconds.

Agent forwarding (`ForwardAgent`) should stay off for hosts you do not trust.
The device cannot show which host asked for a signature.

### Adding the key to a host

The key is the one `ssh-add -L` lists, with comment `ssh-break-glass`. Add that
single line to the target account's `~/.ssh/authorized_keys`, then confirm the
fingerprint matches the one on the device's Public key screen.

## Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `device unavailable, listing no keys` in the log | No Flipper found, or it is not in Sign over USB | Connect the Flipper and open Sign over USB |
| `permission denied` on the serial port | The udev rule is not active | Reinstall the package, or replug the Flipper |
| `in use by another program` | Another program holds the port | Close the Flipper app's other tools or other terminals using it |
| `no reply from the device (is it in Sign over USB mode?)` | The device is on another screen | Open Sign over USB |
| `device key differs from the key the agent listed` | The device's key changed, for example after a retire | Run `ssh-add -L` again and update `authorized_keys` |
| `Flipper Zero serial ports found (...): pass -serial to choose one` | Two devices connected | Disconnect one, or run the agent with `-serial` |
| `another agent is answering on` | A second agent is running on the same socket | Stop the other agent |

## Behaviour

- **One request at a time.** The device accepts one request. A second `ssh`
  request waits until the first is answered.
- **Approval window.** The device waits 30 seconds for a press. The agent waits
  35 seconds, so a late press is still read.
- **No cached connection.** Each operation opens the port, does its work and
  closes it. Unplugging, replugging or leaving Sign over USB needs no restart.
- **Key check.** A signing request is refused unless the device's key is the
  one the agent listed.
- **Unplugged.** With no device, the agent lists no keys and `ssh` moves on to
  its other keys. Signing fails.
- **Read-only.** Add, Remove, Lock and similar operations are refused.

## Options

    ssh-break-glass-agent [-serial /dev/ttyACM0] [-socket PATH]
    ssh-break-glass-agent -version

- `-serial` picks the port. By default the Flipper is found by its USB identity.
- `-socket` is required only when the agent is not started by systemd socket
  activation. A socket another agent is answering on is never replaced.

## Protocol

The serial protocol is defined in `PROTOCOL.md` in
[rossigee/ssh-break-glass](https://github.com/rossigee/ssh-break-glass). The
vectors in `testdata/protocol-v1.json` are a copy of that repository's
`tests/vectors/protocol-v1.json`. CI fails if the two differ.

## Build and test

    go build -o ssh-break-glass-agent .
    go test -race ./...
    python3 -m venv .venv && .venv/bin/pip install -r test/requirements.txt
    .venv/bin/python test/e2e.py approve
    .venv/bin/python test/e2e.py deny

`test/e2e.py` runs the real binary against a fake device on a pseudo-terminal,
with the real `ssh-add` and `ssh-keygen`. It checks the software path only.
The fake device does not press a button.

Build a package for one architecture:

    packaging/build-deb.sh 0.1.0 amd64 dist

This needs `nfpm` v2.49.2 on the path. CI builds the packages, installs them
on Ubuntu 26.04 in a container, runs `systemd-analyze verify`, `udevadm verify`
and `lintian`, then purges them.

## Layout

| Path | Contents |
|---|---|
| `main.go` | Command line, socket and systemd activation, serial port |
| `protocol/` | Framing, CRC-16, message encoding and parsing |
| `device/` | Serial session: HELLO, one request at a time, port discovery |
| `agent/` | `ssh-agent` interface, signature wrapping for ssh-ed25519 |
| `testdata/` | Protocol test vectors |
| `test/` | End-to-end check with a fake device |
| `packaging/` | nfpm config, systemd units, udev rule, man page, build script |

## Not done

- Hardware test on `arm64` (CI builds and checks the package only).
- Windows and macOS builds.

## Security

See [SECURITY.md](SECURITY.md).

## Licence

GNU General Public License v3.0. See [LICENSE](LICENSE).
