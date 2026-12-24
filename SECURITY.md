# Security

## Reporting a problem

Report security problems privately through GitHub's
"Report a vulnerability" button on the repository's Security tab. Do not open
a public issue for a problem that could let someone sign with the key.

## What the agent protects

- The private key is generated on the device and never leaves it. The agent
  holds only the public key.
- Every signature needs a button press on the device. The device shows the
  SHA256 of the data first, and waits 30 seconds for the press.
- The agent refuses to add, remove, lock or unlock keys.
- The socket is mode 0600 in the user's runtime directory.

## What it does not protect

- Anyone who can run commands as your user can use the socket while the device is
  connected, and can ask for a signature. The button press on the device is the
  control: check the hash shown on the device before you press OK.
- Agent forwarding to a host you do not trust gives that host the same
  signing requests. The device cannot show which host asked.
- Signing with the break-glass key is only as safe as the device. Keep it
  stored offline when it is not in use.

## Supported versions

Only the latest release receives fixes.
