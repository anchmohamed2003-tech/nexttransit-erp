"""License verification for NextTransit ERP (ships inside the application).

The application only contains the PUBLIC key, so it can verify a license but
can never create one. Keys are created with license_tool.py, which holds the
private key and must never be given to a client.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
import uuid
from datetime import date, timedelta
from pathlib import Path

# Paste the value printed by:  python license_tool.py init
PUBLIC_KEY_B64 = "_d6hc55n2TQXNCWHHNZO912Gbo-iQXpaMUejzd1pSnI"
# Address of YOUR license server, e.g. "http://127.0.0.1:8080". Empty = no online purchase.
LICENSE_SERVER_URL = os.environ.get(
    "NEXTTRANSIT_LICENSE_SERVER_URL", "http://127.0.0.1:8080"
).rstrip("/")

PRODUCT = "NextTransit ERP"
ONLINE_OK_TTL = 20      # seconds a successful connection check is trusted
ONLINE_FAIL_TTL = 3     # seconds a failed check is trusted before trying again
PREFIX = "NT1"
RECHECK_SECONDS = 300


class LicenseError(Exception):
    pass


_online_state = {"at": 0.0, "ok": False}


def is_online(force: bool = False) -> bool:
    """True when the NextTransit server can be reached. The application refuses to run otherwise."""
    if not LICENSE_SERVER_URL:
        return True
    now = time.time()
    ttl = ONLINE_OK_TTL if _online_state["ok"] else ONLINE_FAIL_TTL
    if not force and now - _online_state["at"] < ttl:
        return _online_state["ok"]
    ok = False
    try:
        request = urllib.request.Request(LICENSE_SERVER_URL.rstrip("/") + "/healthz", method="GET")
        with urllib.request.urlopen(request, timeout=4) as response:
            ok = response.status == 200
    except Exception:
        ok = False
    _online_state["at"] = time.time()
    _online_state["ok"] = ok
    return ok


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _raw_machine_guid() -> str:
    try:
        import winreg  # Windows only

        flags = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, flags) as key:
            return str(winreg.QueryValueEx(key, "MachineGuid")[0])
    except Exception:
        pass
    for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            value = Path(candidate).read_text().strip()
            if value:
                return value
        except OSError:
            continue
    return str(uuid.getnode())


def machine_id() -> str:
    """Short code identifying this computer, e.g. 1A2B3-4C5D6-7E8F9-0A1B2."""
    digest = hashlib.sha256(("nexttransit|" + _raw_machine_guid()).encode("utf-8")).hexdigest().upper()[:20]
    return "-".join(digest[i:i + 5] for i in range(0, 20, 5))


def data_dir() -> Path:
    override = os.environ.get("NEXTTRANSIT_LICENSE_DIR")
    if override:
        return Path(override)
    appdata = os.environ.get("APPDATA")
    return Path(appdata) / "NextTransit" if appdata else Path.home() / ".nexttransit"


def _public_key():
    if not PUBLIC_KEY_B64:
        raise LicenseError("The vendor public key is not configured in license_check.py.")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    return Ed25519PublicKey.from_public_bytes(_b64d(PUBLIC_KEY_B64))


def verify_token(
    token: str,
    machine: str | None = None,
    today: date | None = None,
    tenant_id: str | None = None,
) -> dict:
    """Return the license payload, or raise LicenseError with a readable reason."""
    from cryptography.exceptions import InvalidSignature

    parts = (token or "").strip().split(".")
    if len(parts) != 3 or parts[0] != PREFIX:
        raise LicenseError("This is not a valid license key.")
    try:
        payload_bytes = _b64d(parts[1])
        signature = _b64d(parts[2])
        _public_key().verify(signature, payload_bytes)
        payload = json.loads(payload_bytes.decode("utf-8"))
    except InvalidSignature:
        raise LicenseError("The license key is not authentic.")
    except LicenseError:
        raise
    except Exception:
        raise LicenseError("This is not a valid license key.")
    if not isinstance(payload, dict) or payload.get("product") != PRODUCT:
        raise LicenseError("This license is for a different product.")
    token_tenant = payload.get("tenant_id")
    if tenant_id is not None:
        if str(token_tenant or "") != tenant_id:
            raise LicenseError("This license was issued for another organization.")
    elif token_tenant:
        raise LicenseError("This is an organization license, not a computer license.")
    else:
        bound = str(payload.get("machine", "")).upper()
        if bound != "ANY" and bound != (machine or machine_id()).upper():
            raise LicenseError("This license was issued for another computer.")
    try:
        expires = date.fromisoformat(str(payload.get("expires")))
    except ValueError:
        raise LicenseError("The license has no valid expiry date.")
    if (today or date.today()) > expires:
        raise LicenseError("The license expired on {}.".format(expires.isoformat()))
    return payload


class LicenseManager:
    def __init__(self, directory=None):
        self.dir = Path(directory) if directory else data_dir()
        self.key_path = self.dir / "license.key"
        self.clock_path = self.dir / "license.clock"
        self.machine = machine_id()
        self.info: dict | None = None
        self.error = ""
        self._checked = 0.0
        self.reload()

    def _clock_ok(self) -> None:
        today = date.today()
        try:
            last = date.fromisoformat(self.clock_path.read_text().strip())
        except (OSError, ValueError):
            last = None
        if last and today < last - timedelta(days=1):
            raise LicenseError("The system date was set back. Correct the date to continue.")
        if last is None or today > last:
            try:
                self.dir.mkdir(parents=True, exist_ok=True)
                self.clock_path.write_text(today.isoformat())
            except OSError:
                pass

    def reload(self) -> None:
        self._checked = time.time()
        self.info = None
        try:
            try:
                token = self.key_path.read_text(encoding="utf-8")
            except OSError:
                raise LicenseError("No license is installed on this computer.")
            payload = verify_token(token, self.machine)
            self._clock_ok()
            self.info = payload
            self.error = ""
        except LicenseError as exc:
            self.error = str(exc)

    def activate(self, token: str) -> None:
        verify_token(token, self.machine)  # raises LicenseError if refused
        self.dir.mkdir(parents=True, exist_ok=True)
        self.key_path.write_text(token.strip(), encoding="utf-8")
        self.reload()
        if not self.info:
            raise LicenseError(self.error or "The license could not be activated.")

    def valid(self) -> bool:
        if time.time() - self._checked > RECHECK_SECONDS:
            self.reload()
        return self.info is not None

    def allows_module(self, module: str) -> bool:
        modules = (self.info or {}).get("modules") or []
        return "*" in modules or module in modules

    def days_left(self) -> int | None:
        if not self.info:
            return None
        return (date.fromisoformat(self.info["expires"]) - date.today()).days

    # ---------- online purchase / renewal ----------
    def server_enabled(self) -> bool:
        return bool(LICENSE_SERVER_URL)

    def _server(self, method: str, path: str, payload: dict | None = None, headers: dict | None = None) -> dict:
        base = LICENSE_SERVER_URL.rstrip("/")
        if not (base.startswith("https://") or base.startswith("http://127.0.0.1") or base.startswith("http://localhost")):
            raise LicenseError("The license server address must use https.")
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = urllib.request.Request(base + path, data=body, method=method)
        request.add_header("Content-Type", "application/json")
        for key, value in (headers or {}).items():
            request.add_header(key, value)
        try:
            with urllib.request.urlopen(request, timeout=8) as response:
                return json.loads(response.read(65536).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                message = json.loads(exc.read(4096).decode("utf-8")).get("error")
            except Exception:
                message = None
            raise LicenseError(message or "The license server refused the request.")
        except Exception:
            raise LicenseError("The license server cannot be reached. Check the internet connection or enter a key manually.")

    def fetch_plans(self) -> list:
        return self._server("GET", "/api/plans").get("plans", [])

    @property
    def order_path(self) -> Path:
        return self.dir / "order.json"

    def pending_order(self) -> dict | None:
        try:
            return json.loads(self.order_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def create_order(self, customer: str, email: str, plan_id: str) -> dict:
        reply = self._server("POST", "/api/orders", {
            "customer": customer, "email": email, "plan": plan_id, "machine": self.machine,
        })
        order = {
            "order_id": reply["order_id"], "secret": reply["secret"],
            "plan": reply.get("plan", {}), "instructions": reply.get("payment_instructions", ""),
            "checkout_url": reply.get("checkout_url", ""),
        }
        self.dir.mkdir(parents=True, exist_ok=True)
        self.order_path.write_text(json.dumps(order), encoding="utf-8")
        return order

    def create_tenant_order(self, customer: str, email: str, plan_id: str, tenant_id: str) -> dict:
        return self._server("POST", "/api/orders", {
            "customer": customer,
            "email": email,
            "plan": plan_id,
            "tenant_id": tenant_id,
        })

    def check_tenant_order(self, order_id: int, secret: str) -> dict:
        return self._server(
            "GET", "/api/orders/{}".format(int(order_id)),
            headers={"X-Order-Secret": secret},
        )

    def check_order(self) -> str:
        """Ask the server about the pending order. Returns pending / activated / rejected / none."""
        order = self.pending_order()
        if not order:
            return "none"
        reply = self._server("GET", "/api/orders/{}".format(int(order["order_id"])), headers={"X-Order-Secret": order["secret"]})
        status = reply.get("status")
        if status == "approved" and reply.get("license"):
            self.activate(reply["license"])
            self.order_path.unlink(missing_ok=True)
            return "activated"
        if status in {"rejected", "failed"}:
            self.order_path.unlink(missing_ok=True)
            return "rejected"
        return "pending"

    def cancel_order(self) -> None:
        self.order_path.unlink(missing_ok=True)
