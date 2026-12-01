"""Linux smoke test. Run pnpm build, then python3 spec/integration/linux-usb.py with python-fido2 installed."""

import os
import subprocess
import time
from pathlib import Path

from fido2.ctap2 import Ctap2
from fido2.hid import open_device


def find_device(process):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"USB authenticator exited with status {process.returncode}")
        for path in Path("/sys/class/hidraw").glob("hidraw*"):
            if f"HID_PHYS=nid-webauthn/{process.pid}" in (path / "device/uevent").read_text().splitlines():
                return open_device(str(Path("/dev") / path.name))
        time.sleep(0.02)
    raise TimeoutError("Linux did not expose the virtual security key")


def check_device(device, rp_id):
    ctap = Ctap2(device, strict_cbor=True)
    keys = {}
    for name in ["alice", "bob"]:
        registration = ctap.make_credential(
            os.urandom(32), {"id": rp_id, "name": "Test RP"},
            {"id": name.encode(), "name": name, "displayName": name},
            [{"type": "public-key", "alg": -7}], options={"rk": True, "uv": True},
        )
        cred = registration.auth_data.credential_data
        keys[cred.credential_id] = cred.public_key
    for allowed in [None, [{"type": "public-key", "id": next(iter(keys))}]]:
        challenge = os.urandom(32)
        assertions = ctap.get_assertions(rp_id, challenge, allow_list=allowed, options={"uv": True})
        assert len(assertions) == (2 if allowed is None else 1)
        for assertion in assertions:
            assert assertion.auth_data.is_user_present() and assertion.auth_data.is_user_verified()
            assertion.verify(challenge, keys[assertion.credential["id"]])


if __name__ == "__main__":
    cli = Path(__file__).resolve().parents[2] / "dist/src/usb/cli.js"
    rp_id = "usb.example.test"
    with subprocess.Popen(["node", cli, rp_id]) as service:
        try:
            device = find_device(service)
            try:
                check_device(device, rp_id)
            finally:
                device.close()
        finally:
            service.terminate()
