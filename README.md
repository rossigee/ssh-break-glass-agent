# ssh-break-glass-agent

Host-side ssh-agent shim for the offline break-glass SSH key on a Flipper Zero.

The shim lets `ssh` use the device's key over USB serial. The device holds the
key and signs only after a button press on the device. The shim forwards each
signing request, and returns the signature to the SSH client.

Status: not yet implemented. Tracked in
[rossigee/ssh-break-glass#1](https://github.com/rossigee/ssh-break-glass/issues/1).

## The contract

The serial protocol between the device and this shim is defined in the device
repository, `PROTOCOL.md` in [rossigee/ssh-break-glass](https://github.com/rossigee/ssh-break-glass).
Its test vectors in `tests/vectors/` are the reference for any implementation.

## Licence

GNU General Public License v3.0. See [LICENSE](LICENSE).
