"""Local end-to-end check: fake device on a pty, the real shim binary, real ssh tools.

Usage: local_e2e.py approve|deny
The fake device answers every signing request with the given decision. No button
press is simulated, so this checks the software path only, not the device screen.
"""
import os
import pty
import shutil
import struct
import subprocess
import sys
import tempfile
import threading

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

AGENT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CRC_POLY = 0x1021


def crc16(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ CRC_POLY) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def frame(msg_type, payload):
    head = bytes([0xA5, msg_type]) + struct.pack("<H", len(payload)) + payload
    return head + struct.pack("<H", crc16(head))


def read_exact(fd, n):
    buf = b""
    while len(buf) < n:
        chunk = os.read(fd, n - len(buf))
        if not chunk:
            raise EOFError("serial closed")
        buf += chunk
    return buf


def read_frame(fd):
    head = read_exact(fd, 4)
    assert head[0] == 0xA5, "bad magic from host"
    n = struct.unpack("<H", head[2:4])[0]
    rest = read_exact(fd, n + 2)
    assert crc16(head + rest[:n]) == struct.unpack("<H", rest[n:])[0], "bad CRC from host"
    return head[1], rest[:n]


def fake_device(master, key, decision, log):
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    while True:
        try:
            msg_type, payload = read_frame(master)
        except EOFError:
            return
        if msg_type == 0x01:
            os.write(master, frame(0x81, bytes([1]) + pub))
        elif msg_type == 0x02:
            req_id = struct.unpack("<I", payload[0:4])[0]
            label_len = payload[4]
            data_len = struct.unpack("<H", payload[5 + label_len:7 + label_len])[0]
            data = payload[7 + label_len:7 + label_len + data_len]
            log.append((req_id, data))
            if decision == "approve":
                body = struct.pack("<I", req_id) + bytes([0]) + key.sign(data)
            else:
                body = struct.pack("<I", req_id) + bytes([1])
            os.write(master, frame(0x82, body))


def run(cmd, env, **kw):
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60, **kw)


def main():
    decision = sys.argv[1]
    assert decision in ("approve", "deny")
    workdir = tempfile.mkdtemp(prefix="bg-e2e-")
    sock = os.path.join(workdir, "agent.sock")
    binary = os.path.join(workdir, "ssh-break-glass-agent")
    build = subprocess.run(["go", "build", "-o", binary, "."], cwd=AGENT_DIR, capture_output=True, text=True)
    if build.returncode != 0:
        print(build.stdout, build.stderr)
        return 1

    master, slave = pty.openpty()
    slave_name = os.ttyname(slave)
    key = Ed25519PrivateKey.generate()
    seen = []
    threading.Thread(target=fake_device, args=(master, key, decision, seen), daemon=True).start()

    shim = subprocess.Popen([binary, "-serial", slave_name, "-socket", sock],
                            stderr=subprocess.PIPE, text=True)
    ready = shim.stderr.readline()
    print("shim:", ready.strip())
    if "listening" not in ready:
        print("shim did not start")
        return 1

    env = dict(os.environ, SSH_AUTH_SOCK=sock)
    listed = run(["ssh-add", "-L"], env)
    print("ssh-add -L exit", listed.returncode, listed.stdout.strip()[:60], listed.stderr.strip())
    if listed.returncode != 0 or "ssh-ed25519" not in listed.stdout:
        return 1
    pub_line = listed.stdout.strip()
    pub_file = os.path.join(workdir, "device.pub")
    with open(pub_file, "w") as f:
        f.write(pub_line + "\n")

    msg = os.path.join(workdir, "msg.txt")
    with open(msg, "w") as f:
        f.write("local test message\n")
    signed = run(["ssh-keygen", "-Y", "sign", "-f", pub_file, "-n", "e2e-test", msg], env)
    print("ssh-keygen -Y sign exit", signed.returncode, signed.stderr.strip()[-200:])

    ok = False
    if decision == "approve":
        if signed.returncode == 0:
            allowed = os.path.join(workdir, "allowed_signers")
            with open(allowed, "w") as f:
                f.write("tester " + pub_line + "\n")
            with open(msg) as f:
                verify = subprocess.run(
                    ["ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "tester",
                     "-n", "e2e-test", "-s", msg + ".sig"],
                    input=f.read(), capture_output=True, text=True, timeout=60)
            print("ssh-keygen -Y verify exit", verify.returncode, verify.stdout.strip() or verify.stderr.strip())
            ok = verify.returncode == 0
    else:
        ok = signed.returncode != 0 and not os.path.exists(msg + ".sig")
        print("signing refused as expected:", ok)

    print("device saw requests:", [(rid, len(d), d[:8].hex()) for rid, d in seen])
    shim.terminate()
    shim.wait(timeout=10)
    shutil.rmtree(workdir, ignore_errors=True)
    print("RESULT", decision, "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
