#!/usr/bin/env python3
"""Upload xDrip+/Nightscout readings to Dexcom Clarity as a Dexcom G7 app.

Protocol mirror of the Dexcom G7 Android app v2.15 (as reverse-engineered in
Juggluco's GPL clarity code): OAuth PKCE login, GCS endpoint discovery,
SignedMessage envelopes, P-256 client certificate (mTLS), session-key bootstrap,
then the Clarity bulk data post (DataPost with GlucoseRecord/SensorSessionRecord).

Usage:
  clarity_upload.py login         # opens/pastes a Dexcom OAuth URL once
  clarity_upload.py upload        # sends new Nightscout readings to Clarity
  clarity_upload.py status
  clarity_upload.py selftest
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import os
import secrets
import struct
import sys
import time
import urllib.parse
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from provider import (  # noqa: E402
    Provider, b64url, unb64url, b64std, unbase64, compact_json,
    local_timestamp, utc_timestamp, hmac256, SOFTWARE_ID,
)

CONFIG_DIR = Path.home() / ".config" / "clarity-upload"
CONFIG_PATH = CONFIG_DIR / "config.json"
STATE_PATH = CONFIG_DIR / "state.json"
MTLS_BUNDLE = CONFIG_DIR / "mtls.pem"

DEFAULT_NIGHTSCOUT = "http://localhost:1337"
NIGHTSCOUT_UA = "Mozilla/5.0"
OAUTH_CLIENT_ID = "B7DC62F4-7A40-44B0-A48B-98A95039A48A"
OAUTH_CLIENT_SECRET = "12C8CA22-60EB-451F-A5F5-CE8F4DA19154"
OAUTH_REDIRECT = "dexcomg7://uam_redirect_uri"
OAUTH_TOKEN_URL = "https://global.dexcom.com/identity/connect/token"
OAUTH_SCOPES = "AccountManagement openid offline_access DataShare egv event calibration"
GCS_URL = "https://gcs2.dexcom.com/gcs/listOfUrls"
DEFAULT_RUNTIME_INFO = {
    "AppName": "com.dexcom.g7",
    "AppVersion": "2.15.0",
    "AppNumber": "SW12299",
    "DeviceOsName": "Android",
    "DeviceManufacturer": "Google",
    "DeviceModel": "Pixel 4",
    "DeviceOsVersion": "13",
}


def load_json(path: Path, default):
    if not path.exists():
        return default
    with open(path) as f:
        return json.load(f)


def save_json(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w") as f:
        json.dump(value, f, indent=2, sort_keys=False)
        f.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


# ---------- OAuth ----------

def form_encode(s: str) -> str:
    return urllib.parse.quote(s, safe="-._~")


def token_claims(token: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise RuntimeError("Dexcom returned an invalid token")
    return json.loads(unb64url(parts[1]).decode())


def begin_login(country: str, locale: str, device: dict) -> dict:
    state = b64url(secrets.token_bytes(32))
    nonce = b64url(secrets.token_bytes(32))
    verifier = b64url(secrets.token_bytes(32))
    attempt = {
        "created": int(time.time()),
        "state": state,
        "nonce": nonce,
        "verifier": verifier,
        "countryCode": country,
        "appInstanceId": str(uuid.uuid4()),
        "installationId": str(uuid.uuid4()),
        "hardwareId": b64url(secrets.token_bytes(16)),
        "runtimeInfo": {
            "AppName": "com.dexcom.g7",
            "AppVersion": "2.15.0",
            "AppNumber": "SW12299",
            "DeviceOsName": "Android",
            "DeviceManufacturer": device.get("manufacturer", "Google"),
            "DeviceModel": device.get("model", "Pixel 4"),
            "DeviceOsVersion": device.get("osVersion", "13"),
        },
    }
    challenge = b64url(hashlib.sha256(verifier.encode()).digest())
    q = (
        f"client_id={form_encode(OAUTH_CLIENT_ID)}"
        f"&response_type=code%20id_token"
        f"&redirect_uri={form_encode(OAUTH_REDIRECT)}"
        f"&scope={form_encode(OAUTH_SCOPES)}"
        f"&prompt=login&state={state}&nonce={nonce}"
        f"&code_challenge_method=S256&code_challenge={challenge}"
        f"&ui_locales={form_encode(locale)}&phone_location_country_code={country}"
    )
    attempt["url"] = "https://global.dexcom.com/identity/connect/authorize?" + q
    return attempt


def parse_callback(callback: str) -> dict:
    callback = callback.strip()
    if not callback.startswith(OAUTH_REDIRECT) or len(callback) <= len(OAUTH_REDIRECT):
        raise RuntimeError("Unexpected Dexcom login redirect (must start with dexcomg7://uam_redirect_uri)")
    if callback[len(OAUTH_REDIRECT)] not in "#?":
        raise RuntimeError("Unexpected Dexcom login redirect separator")
    raw = callback[len(OAUTH_REDIRECT) + 1:]
    fields = {}
    for part in raw.split("&"):
        if not part:
            continue
        k, sep, v = part.partition("=")
        if not sep:
            raise RuntimeError("Invalid login redirect parameter")
        k = urllib.parse.unquote_plus(k)
        v = urllib.parse.unquote_plus(v)
        if not k or not v:
            raise RuntimeError("Invalid or empty login redirect parameter")
        fields[k] = v
    return fields


def exchange_login(attempt: dict, callback: str) -> dict:
    if int(time.time()) - attempt["created"] > 900:
        raise RuntimeError("Dexcom sign-in expired; run login again")
    fields = parse_callback(callback)
    if fields.get("state") != attempt["state"]:
        raise RuntimeError("Dexcom sign-in state does not match")
    if "error" in fields:
        raise RuntimeError(f"Dexcom did not authorize sign-in: {fields.get('error_description') or fields['error']}")
    id_claims = token_claims(fields["id_token"])
    if id_claims.get("nonce") != attempt["nonce"] or not _is_uuid(id_claims.get("sub")):
        raise RuntimeError("Dexcom login token does not match this sign-in")
    form = (
        f"grant_type=authorization_code&client_id={form_encode(OAUTH_CLIENT_ID)}"
        f"&client_secret={form_encode(OAUTH_CLIENT_SECRET)}"
        f"&redirect_uri={form_encode(OAUTH_REDIRECT)}"
        f"&code={form_encode(fields['code'])}"
        f"&code_verifier={form_encode(attempt['verifier'])}"
    )
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
        "X-Dexcom-Country": "",
    }
    r = requests.post(OAUTH_TOKEN_URL, data=form, headers=headers, timeout=30)
    if r.status_code != 200:
        raise RuntimeError(f"Dexcom token exchange failed: HTTP {r.status_code}: {r.text[:500]}")
    j = r.json()
    access = j["access_token"]
    refresh = j["refresh_token"]
    claims = token_claims(access)
    account = claims.get("sub")
    country = claims.get("country_code")
    if not _is_uuid(account) or claims.get("client_id") != OAUTH_CLIENT_ID or id_claims["sub"] != account:
        raise RuntimeError("Dexcom returned an unexpected account or client")
    expiry = min(claims["exp"], int(time.time()) + int(j["expires_in"]))
    cfg = {
        "schema": "clarity-upload-setup/1",
        "countryCode": country or attempt["countryCode"],
        "clientId": OAUTH_CLIENT_ID,
        "clientSecret": OAUTH_CLIENT_SECRET,
        "tokenUrl": OAUTH_TOKEN_URL,
        "account": account,
        "accessToken": access,
        "refreshToken": refresh,
        "tokenExpiresAt": expiry,
        "appInstanceId": attempt["appInstanceId"],
        "installationId": attempt["installationId"],
        "hardwareId": attempt["hardwareId"],
        "runtimeInfo": attempt["runtimeInfo"],
    }
    cfg["deviceId"] = Provider().device_id(cfg["hardwareId"])
    return cfg


def _is_uuid(s) -> bool:
    if not isinstance(s, str) or len(s) != 36:
        return False
    try:
        uuid.UUID(s)
        return s == s.lower()
    except ValueError:
        return False


# ---------- HTTP + config ----------

def refresh_access(cfg: dict, force: bool = False):
    if not force and int(cfg.get("tokenExpiresAt", 0)) > int(time.time()) + 120:
        return
    refresh = cfg.get("refreshToken", "")
    if not refresh:
        raise RuntimeError("Sign in to Dexcom again (no refresh token)")
    form = (
        "grant_type=refresh_token"
        f"&client_id={form_encode(cfg['clientId'])}"
        f"&refresh_token={form_encode(refresh)}"
    )
    if cfg.get("clientSecret"):
        form += f"&client_secret={form_encode(cfg['clientSecret'])}"
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
    if cfg.get("countryCode"):
        headers["X-Dexcom-Country"] = cfg["countryCode"]
    r = requests.post(cfg["tokenUrl"], data=form, headers=headers, timeout=30)
    if r.status_code != 200:
        raise RuntimeError(f"Dexcom token refresh failed: HTTP {r.status_code}: {r.text[:300]}")
    j = r.json()
    access = j["access_token"]
    claims = token_claims(access)
    if claims.get("sub") and claims["sub"] != cfg["account"]:
        raise RuntimeError("Refreshed token account mismatch")
    if claims.get("client_id") and claims["client_id"] != cfg["clientId"]:
        raise RuntimeError("Refreshed token client mismatch")
    cfg["accessToken"] = access
    cfg["tokenExpiresAt"] = int(time.time()) + int(j["expires_in"])
    if j.get("refresh_token"):
        cfg["refreshToken"] = j["refresh_token"]
    save_json(CONFIG_PATH, cfg)


def _check_dexcom_url(url: str):
    if not url.startswith("https://") or any(c in url for c in "\r\n\t @#"):
        raise RuntimeError("Invalid Clarity HTTPS URL")
    host = url[8:].split("/", 1)[0]
    if not (host.endswith(".dexcom.com") or host.endswith(".dexcom.eu")):
        raise RuntimeError("Expected a Dexcom endpoint")


def _security_headers(cfg: dict, h: dict) -> dict:
    return {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": "Bearer " + cfg["accessToken"],
        "X-Account-Id": cfg["account"],
        "X-Software-Id": SOFTWARE_ID,
        "X-Trace-Id": h["RequestId"],
        "X-Security-Schema": "SignedMessage",
    }


def discover_endpoints(cfg: dict, provider: Provider):
    account = cfg["account"]
    h = provider.message_header(account, cfg["appInstanceId"], str(uuid.uuid4()), session=False)
    req = {
        "CountryCode": cfg["countryCode"],
        "UrlTypes": ["UDP_API_GATEWAY_BASE", "CLM_PROXY"],
        "SoftwareNumber": "SW12299",
        "AppVersion": "2.15",
    }
    wire = provider.seal(h, compact_json(req).encode())
    r = requests.post(GCS_URL, data=wire.encode(), headers=_security_headers(cfg, h), timeout=30)
    if r.status_code != 200:
        raise RuntimeError(f"Dexcom service discovery failed: HTTP {r.status_code}: {r.text[:500]}")
    _, plain = provider.open_response(r.text, h["RequestId"], account, permit_null_account=True)
    endpoints = json.loads(plain)
    gateway = certificates = None
    for entry in endpoints:
        t = entry.get("UrlType")
        if t == "UDP_API_GATEWAY_BASE":
            gateway = entry.get("Url")
        elif t == "CLM_PROXY":
            certificates = entry.get("Url")
    if not gateway or not certificates:
        raise RuntimeError("Dexcom discovery missing gateway or certificate service")
    _check_dexcom_url(gateway)
    _check_dexcom_url(certificates)
    if not gateway.endswith("/") or not certificates.endswith("/"):
        raise RuntimeError("Unexpected Dexcom service base URL")
    cfg["sessionUrl"] = gateway + "security/v1/patient/updateSessionKeys"
    cfg["bulkUrl"] = gateway + "bulkData/v1/patient/postBulkData"
    cfg["certificateUrl"] = certificates + "Certificate/UserCert"
    save_json(CONFIG_PATH, cfg)


# ---------- mTLS client certificate ----------

def _generate_csr():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "dexcom.com"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Dexcom"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "R&D"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "San Diego"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "California"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
    ])
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    priv_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode()
    return priv_pem, csr_pem


def _mtls_valid(cfg: dict) -> bool:
    from cryptography import x509
    mtls = cfg.get("mtls")
    if not mtls or mtls.get("account") != cfg["account"] or mtls.get("hardwareId") != cfg["hardwareId"] or mtls.get("deviceId") != cfg["deviceId"]:
        return False
    try:
        leaf = x509.load_pem_x509_certificate(mtls["certificatePem"].encode())
        issuer = x509.load_pem_x509_certificate(mtls["issuerPem"].encode())
        now = datetime.now(timezone.utc)
        if leaf.not_valid_before_utc > now or leaf.not_valid_after_utc < now + timedelta(seconds=86400):
            return False
        if issuer.not_valid_before_utc > now or issuer.not_valid_after_utc < now:
            return False
        leaf.verify_directly_issued_by(issuer)
        return True
    except Exception:
        return False


def _write_mtls_bundle(cfg: dict):
    mtls = cfg["mtls"]
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    data = mtls["privateKeyPem"] + mtls["certificatePem"] + mtls["issuerPem"]
    MTLS_BUNDLE.write_text(data)
    os.chmod(MTLS_BUNDLE, 0o600)


def ensure_certificate(cfg: dict, provider: Provider):
    if _mtls_valid(cfg):
        if not MTLS_BUNDLE.exists():
            _write_mtls_bundle(cfg)
        return
    if not cfg.get("certificateUrl"):
        discover_endpoints(cfg, provider)
        save_json(CONFIG_PATH, cfg)
    pending = cfg.get("mtlsPending")
    if (not pending or pending.get("account") != cfg["account"] or pending.get("hardwareId") != cfg["hardwareId"]
            or pending.get("deviceId") != cfg["deviceId"] or "privateKeyPem" not in pending):
        priv_pem, csr_pem = _generate_csr()
        cfg["mtlsPending"] = {
            "account": cfg["account"], "hardwareId": cfg["hardwareId"], "deviceId": cfg["deviceId"],
            "privateKeyPem": priv_pem, "csrPem": csr_pem,
        }
        save_json(CONFIG_PATH, cfg)
        pending = cfg["mtlsPending"]
    h = provider.message_header(cfg["account"], cfg["appInstanceId"], str(uuid.uuid4()), session=False)
    req = {
        "DeviceId": cfg["deviceId"],
        "HardwareId": cfg["hardwareId"],
        "RuntimeInfo": cfg["runtimeInfo"],
        "UserCsr": pending["csrPem"],
    }
    wire = provider.seal(h, compact_json(req).encode())
    r = requests.post(cfg["certificateUrl"], data=wire.encode(), headers=_security_headers(cfg, h), timeout=30)
    if r.status_code == 401:
        refresh_access(cfg, force=True)
        raise RuntimeError("Access token refreshed; retry the upload")
    if r.status_code != 200:
        raise RuntimeError(f"Dexcom client certificate failed: HTTP {r.status_code}: {r.text[:500]}")
    _, plain = provider.open_response(r.text, h["RequestId"], cfg["account"], permit_null_account=True)
    payload = json.loads(plain)
    from cryptography import x509
    cert_der = unb64url(payload["Certificate"])
    issuer_der = unb64url(payload["Issuer"])
    leaf = x509.load_der_x509_certificate(cert_der)
    issuer = x509.load_der_x509_certificate(issuer_der)
    leaf.verify_directly_issued_by(issuer)
    now = datetime.now(timezone.utc)
    if leaf.not_valid_before_utc > now or leaf.not_valid_after_utc < now + timedelta(seconds=86400):
        raise RuntimeError("Issued Dexcom client certificate is not valid")
    from cryptography.hazmat.primitives import serialization as _ser
    cert_pem = leaf.public_bytes(_ser.Encoding.PEM).decode()
    issuer_pem = issuer.public_bytes(_ser.Encoding.PEM).decode()
    cfg["mtls"] = {
        "account": cfg["account"], "hardwareId": cfg["hardwareId"], "deviceId": cfg["deviceId"],
        "privateKeyPem": pending["privateKeyPem"], "certificatePem": cert_pem, "issuerPem": issuer_pem,
    }
    cfg.pop("mtlsPending", None)
    save_json(CONFIG_PATH, cfg)
    _write_mtls_bundle(cfg)


# ---------- Clarity DataPost ----------

def transmitter_id(installation: str, sensor: str) -> str:
    h = hashlib.sha256((installation + "/" + sensor).encode()).digest()
    v = int.from_bytes(h[:8], "big")
    return "99%010d" % (v % 10_000_000_000)


def wrap_content(account: str, value, compressed: bool) -> str:
    content = compact_json(value)
    if compressed:
        content = b64std(gzip.compress(content.encode()))
    mac = hmac256(("DxDs" + account).encode(), content.encode())[:16]
    return compact_json({"Content": content, "Hmac": b64std(mac), "IsZip": compressed})


def make_post(account: str, installation: str, sequence: int, groups: dict, transmitter: str) -> dict:
    entries, manifests, counts = [], [], []
    for record_type, records in groups.items():
        if not records:
            continue
        first = min(records, key=lambda r: r["RecordedSystemTime"])
        last = max(records, key=lambda r: r["RecordedSystemTime"])
        manifest = {
            "Count": len(records),
            "FirstDateTime": _precision(first["RecordedDisplayTime"]),
            "LastDateTime": _precision(last["RecordedDisplayTime"]),
            "RecordType": record_type,
        }
        if record_type in ("GlucoseRecord", "SensorSessionRecord"):
            manifest["FirstKey"] = f"{first['TransmitterId']}|{first['TransmitterTime']}"
            manifest["LastKey"] = f"{last['TransmitterId']}|{last['TransmitterTime']}"
        manifests.append(manifest)
        entries.append({"RecordType": record_type, "Records": compact_json(records)})
        counts.append({"count": len(records), "recordType": record_type})
    empty = {"Entries": []}
    header = {
        "InstallationId": installation,
        "PatientId": account,
        "RecordVersion": "1.1",
        "SequenceNumber": sequence,
        "SourceStream": "Phone18",
        "TransmitterNumber": transmitter,
        "TransmitterSW": "",
        "TransmitterVersion": "",
    }
    return {
        "DataPost": {
            "AccountID": account,
            "PostHeader": wrap_content(account, header, False),
            "PrivateDataContent": wrap_content(account, empty, True),
            "PrivateDataManifest": wrap_content(account, empty, True),
            "PublicDataContent": wrap_content(account, {"Entries": entries}, True),
            "PublicDataManifest": wrap_content(account, {"Entries": manifests}, True),
            "RecordCount": counts,
            "Route": "NORMAL",
            "SequenceID": sequence,
            "Version": 0,
        }
    }


def _precision(s: str) -> str:
    dot = s.find(".")
    if dot < 0 or dot + 4 >= len(s):
        raise ValueError("Invalid record timestamp")
    return s[:dot + 4] + "0000" + s[dot + 4:]


def _arrow(rate: float) -> str:
    if rate <= -3: return "DoubleDown"
    if rate <= -2: return "SingleDown"
    if rate <= -1: return "FortyFiveDown"
    if rate < 1: return "Flat"
    if rate < 2: return "FortyFiveUp"
    if rate < 3: return "SingleUp"
    return "DoubleUp"


_DIRECTION_ARROW = {
    "Flat": "Flat", "FortyFiveUp": "FortyFiveUp", "SingleUp": "SingleUp", "DoubleUp": "DoubleUp",
    "FortyFiveDown": "FortyFiveDown", "SingleDown": "SingleDown", "DoubleDown": "DoubleDown",
}


def glucose_record(reading: dict, tx: str, start: int) -> dict:
    t = int(reading["date"] // 1000)
    utc = utc_timestamp(t)
    local = local_timestamp(t, seven=False)
    direction = reading.get("direction")
    delta = reading.get("delta")
    rate = None
    if reading.get("rate") not in (None, ""):
        rate = float(reading["rate"])
    elif delta not in (None, ""):
        rate = float(delta) / 5.0
    trend = _DIRECTION_ARROW.get(direction) or (_arrow(rate) if rate is not None else "None")
    rec = {
        "RecordVersion": "1.2",
        "Value": int(reading["sgv"]),
        "TransmitterId": tx,
        "TransmitterTime": 79 + t - start,
        "SessionStartTime": 79,
        "InternalStatus": 6,
        "SecondaryAlgorithmState": 12 if trend == "None" else 14,
        "IsBackfilled": False,
        "CapturedBy": "Phone",
        "TrendArrow": trend,
        "RecordedSystemTime": utc,
        "RecordedDisplayTime": local,
        "GlucoseSystemTime": utc,
        "GlucoseDisplayTime": local,
        "CapturedBySystemTime": utc,
        "CapturedByDisplayTime": local,
    }
    if trend != "None" and rate is not None:
        rec["TrendRate"] = round(rate, 4)
    return rec


def session_record(tx: str, start: int, at_time: int, state: str = "SessionStartedOnTransmitterFromThisDisplay") -> dict:
    return {
        "RecordVersion": "1.1",
        "RecordedSystemTime": utc_timestamp(start if state == "SessionStartedOnTransmitterFromThisDisplay" else at_time),
        "RecordedDisplayTime": local_timestamp(start if state == "SessionStartedOnTransmitterFromThisDisplay" else at_time, seven=False),
        "SensorSessionLength": 864000,
        "SensorWarmupLength": 1800,
        "SessionCalibrationType": "FactoryCalMode",
        "SessionId": tx + "|79",
        "SessionState": state,
        "TransmitterId": tx,
        "TransmitterTime": 79 if state == "SessionStartedOnTransmitterFromThisDisplay" else 79 + at_time - start,
    }


# ---------- upload ----------

def _post_with_mtls(url: str, body: bytes, headers: dict, mtls: bool) -> requests.Response:
    kw = {"data": body, "headers": headers, "timeout": 60}
    if mtls:
        kw["cert"] = str(MTLS_BUNDLE)
    return requests.post(url, **kw)


def _bootstrap_session(cfg: dict, provider: Provider) -> None:
    h = provider.message_header(cfg["account"], cfg["appInstanceId"], str(uuid.uuid4()), session=False)
    session_id = str(uuid.uuid4())
    req = {
        "DeviceId": cfg["deviceId"],
        "HardwareId": cfg["hardwareId"],
        "ClientOAuthToken": cfg["accessToken"],
        "RuntimeInfo": cfg["runtimeInfo"],
        "SessionRequestId": session_id,
    }
    wire = provider.seal(h, compact_json(req).encode())
    r = _post_with_mtls(cfg["sessionUrl"], wire.encode(), _security_headers(cfg, h), mtls=True)
    if r.status_code == 401:
        refresh_access(cfg, force=True)
        raise RuntimeError("Access token refreshed; retry the upload")
    if r.status_code != 200:
        raise RuntimeError(f"Clarity session bootstrap failed: HTTP {r.status_code}: {r.text[:800]}")
    resp_h, plain = provider.open_response(r.text, h["RequestId"], cfg["account"])
    keys = json.loads(plain)
    provider.import_session(unb64url(keys["EncKey"]), unb64url(keys["SigKey"]), unb64url(resp_h["EncKey"]["IV"]))


def upload_datapost(cfg: dict, provider: Provider, data_post: dict) -> str:
    """One bootstrap + bulk post; returns ack UUID. Raises DuplicatePostSequenceError on duplicate sequence."""
    refresh_access(cfg)
    ensure_certificate(cfg, provider)
    _bootstrap_session(cfg, provider)
    h = provider.message_header(cfg["account"], cfg["appInstanceId"], str(uuid.uuid4()), session=True)
    wire = provider.seal(h, compact_json(data_post).encode())
    r = _post_with_mtls(cfg["bulkUrl"], wire.encode(), _security_headers(cfg, h), mtls=True)
    if r.status_code == 401:
        refresh_access(cfg, force=True)
        raise RuntimeError("Access token refreshed; retry the upload")
    if r.status_code == 500:
        try:
            j = r.json()
        except Exception:
            j = {}
        if j.get("code") == "DuplicatePostSequence":
            raise DuplicatePostSequenceError()
        raise RuntimeError(f"Clarity upload failed: HTTP 500: {r.text[:800]}")
    if r.status_code != 200:
        raise RuntimeError(f"Clarity upload failed: HTTP {r.status_code}: {r.text[:800]}")
    _, plain = provider.open_response(r.text, h["RequestId"], cfg["account"])
    ack = plain.decode(errors="replace").strip().strip('"')
    if not _is_uuid(ack):
        raise RuntimeError("Unrecognized Clarity acknowledgment")
    return ack


class DuplicatePostSequenceError(Exception):
    pass


# ---------- Nightscout ----------

def nightscout_url(cfg: dict | None = None, override: str | None = None) -> str:
    return (override or os.environ.get("CLARITY_NIGHTSCOUT_URL") or os.environ.get("NIGHTSCOUT_URL")
            or (cfg or {}).get("nightscout") or DEFAULT_NIGHTSCOUT).rstrip("/")


def fetch_nightscout(since_ms: int | None = None, base: str | None = None) -> list[dict]:
    params = {"count": 100000}
    if since_ms is not None:
        params["find[date][$gte]"] = since_ms
    base = (base or nightscout_url()).rstrip("/")
    r = requests.get(base + "/api/v1/entries.json", params=params,
                     headers={"User-Agent": NIGHTSCOUT_UA}, timeout=60)
    r.raise_for_status()
    entries = [e for e in r.json() if e.get("type", "sgv") == "sgv" and isinstance(e.get("sgv"), (int, float))]
    entries.sort(key=lambda e: e["date"])
    return entries


# ---------- state / batch building ----------

def load_state():
    return load_json(STATE_PATH, {
        "sequence": None,
        "uploaded_times": [],
        "sessions": {},          # sensor name -> session start (epoch s)
        "sensor_active": None,   # current sensor name
        "pending": None,         # {sequence, data_post, times}
    })


def build_next_batch(cfg: dict, state: dict, readings: list[dict]) -> dict | None:
    uploaded = set(state.get("uploaded_times", []))
    todo = [r for r in readings if int(r["date"]) not in uploaded]
    if not todo:
        return None
    # skip readings already included in a pending batch
    if state.get("pending"):
        return None
    installation = cfg["installationId"]
    batch = todo[:256]
    # If a sensor session isn't established / is too old / has a big gap, start a new sensor.
    sessions = state.setdefault("sessions", {})
    active = state.get("sensor_active")
    start = sessions.get(active) if active else None
    groups = {"SensorSessionRecord": [], "GlucoseRecord": []}
    batch_times = []
    prev_t = None
    for r in batch:
        t = int(r["date"] // 1000)
        if (start is None or t - start >= 864000 or (prev_t is not None and t - prev_t > 2 * 3600)):
            # new sensor from this reading
            active = "xDrip-" + datetime.fromtimestamp(t).strftime("%Y%m%d-%H%M%S")
            start = t - 300
            sessions[active] = start
            state["sensor_active"] = active
            tx = transmitter_id(installation, active)
            rec = session_record(tx, start, t, "SessionStartedOnTransmitterFromThisDisplay")
            groups["SensorSessionRecord"].append(rec)
            rec2 = dict(rec)
            rec2["SessionState"] = "InSession"
            rec2["TransmitterTime"] = 79 + t - start
            rec2["RecordedSystemTime"] = utc_timestamp(t)
            rec2["RecordedDisplayTime"] = local_timestamp(t, seven=False)
            groups["SensorSessionRecord"].append(rec2)
            first_of_session = True
        else:
            first_of_session = False
        tx = transmitter_id(installation, active)
        groups["GlucoseRecord"].append(glucose_record(r, tx, start))
        batch_times.append(int(r["date"]))
        prev_t = t
    sequence = state.get("sequence")
    if sequence is None:
        sequence = int(time.time() * 1000) % (2**31)
    sequence = int(sequence) + 1
    data_post = make_post(cfg["account"], installation, sequence, groups, tx)
    return {"sequence": sequence, "data_post": data_post, "times": batch_times}


def run_upload(cfg: dict, provider: Provider, limit_batches: int | None = None, dry_run: bool = False, nightscout: str | None = None):
    state = load_state()
    since = max(state["uploaded_times"]) - 600000 if state.get("uploaded_times") else None
    readings = fetch_nightscout(since, nightscout_url(cfg, nightscout))
    print(f"Nightscout: {len(readings)} readings fetched")
    done = 0
    while limit_batches is None or done < limit_batches:
        if state.get("pending"):
            pending = state["pending"]
            print(f"retrying pending batch seq={pending['sequence']} ({len(pending.get('times', []))} readings)")
            batch = pending
        else:
            batch = build_next_batch(cfg, state, readings)
            if not batch:
                break
            state["pending"] = batch
            save_json(STATE_PATH, state)
        if dry_run:
            print(json.dumps(batch["data_post"], indent=1)[:4000])
            state["pending"] = None
            save_json(STATE_PATH, state)
            return
        try:
            ack = upload_datapost(cfg, provider, batch["data_post"])
            print(f"batch seq={batch['sequence']} uploaded ({len(batch['times'])} readings), ack={ack}")
        except DuplicatePostSequenceError:
            print(f"batch seq={batch['sequence']} already stored by Clarity (duplicate sequence)")
        state["sequence"] = batch["sequence"]
        uploaded = set(state.get("uploaded_times", []))
        uploaded.update(int(t) for t in batch["times"])
        state["uploaded_times"] = sorted(uploaded)
        state["pending"] = None
        save_json(STATE_PATH, state)
        done += 1
        if batch is state.get("pending"):
            break


# ---------- CLI ----------

def browser_login(attempt: dict, timeout_s: int = 600) -> str:
    """Open the Dexcom authorize URL in Chrome; the user signs in; capture the
    dexcomg7:// redirect Location header (the fragment carries code + id_token)."""
    import asyncio
    from playwright.async_api import async_playwright

    async def run():
        import shutil
        async with async_playwright() as p:
            common = {
                "headless": False,
                "ignore_default_args": ["--enable-automation"],
                "args": ["--no-sandbox", "--disable-blink-features=AutomationControlled", "--window-size=1280,1000"],
            }
            chrome = os.environ.get("CHROME_PATH") or next(
                (shutil.which(n) for n in ("google-chrome-stable", "google-chrome", "chromium", "chromium-browser", "chrome") if shutil.which(n)),
                None,
            )
            try:
                browser = await p.chromium.launch(executable_path=chrome, **common) if chrome else await p.chromium.launch(channel="chrome", **common)
            except Exception as e:
                raise RuntimeError(
                    "Could not launch Chrome for login. Install Google Chrome, set CHROME_PATH, "
                    "or run: clarity-upload login --paste (" + str(e) + ")"
                ) from e
            ctx = await browser.new_context(locale="en-US", timezone_id="America/Los_Angeles")
            page = await ctx.new_page()
            callbacks = []

            async def on_response(r):
                try:
                    loc = r.headers.get("location", "")
                    if loc.startswith(OAUTH_REDIRECT):
                        callbacks.append(loc)
                except Exception:
                    pass

            page.on("response", lambda r: asyncio.ensure_future(on_response(r)))
            await page.goto(attempt["url"], wait_until="domcontentloaded", timeout=60000)
            deadline = time.time() + timeout_s
            try:
                while time.time() < deadline and not callbacks:
                    if page.is_closed():
                        break
                    await asyncio.sleep(1)
            except Exception:
                pass
            await browser.close()
            return callbacks[-1] if callbacks else None

    cb = asyncio.run(run())
    if not cb:
        raise RuntimeError("Dexcom sign-in did not complete (no dexcomg7:// redirect seen)")
    return cb


def cmd_login(args):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    attempt = begin_login(args.country, args.locale, {
        "manufacturer": args.manufacturer, "model": args.model, "osVersion": args.osversion,
    })
    if args.paste:
        print("\nOpen this URL in a browser, sign in with the Dexcom account that owns the G7 data,")
        print("then copy the final address (starts with dexcomg7://uam_redirect_uri) and paste it below.\n")
        print(attempt["url"])
        print()
        callback = input("Paste redirect URL (or just the fragment after #): ").strip()
        if not callback:
            raise SystemExit("Cancelled")
        if callback.startswith("#") or callback.startswith("?"):
            callback = OAUTH_REDIRECT + callback
    else:
        print("\nOpening Chrome for Dexcom sign-in. Sign in there with the Dexcom account that owns")
        print("the G7 data (finish any email/SMS code or passkey prompt). Keep the window open until")
        print("the script captures the redirect and closes it.\n")
        callback = browser_login(attempt, timeout_s=args.timeout)
    cfg = exchange_login(attempt, callback)
    save_json(CONFIG_PATH, cfg)
    # A new login creates a fresh installation, so old upload state belongs to another install.
    if STATE_PATH.exists():
        STATE_PATH.unlink()
    print(f"Signed in: account {cfg['account']} ({cfg.get('countryCode')})")
    p = Provider()
    discover_endpoints(cfg, p)
    print("Endpoints discovered:")
    for k in ("sessionUrl", "bulkUrl", "certificateUrl"):
        print(f"  {k}: {cfg[k]}")
    ensure_certificate(cfg, p)
    print("Client certificate issued and saved.")
    print(f"Token expires: {datetime.fromtimestamp(cfg['tokenExpiresAt']).isoformat()}")


def cmd_upload(args):
    cfg = load_json(CONFIG_PATH, None)
    if not cfg:
        raise SystemExit("Not logged in; run: clarity-upload login")
    if not cfg.get("sessionUrl"):
        discover_endpoints(cfg, Provider())
    run_upload(cfg, Provider(), limit_batches=args.batches, dry_run=args.dry_run,
               nightscout=args.nightscout)


def cmd_status(args):
    cfg = load_json(CONFIG_PATH, None)
    state = load_state()
    if not cfg:
        print("Not logged in")
        return
    print("account:", cfg["account"])
    print("country:", cfg.get("countryCode"))
    print("token expires:", datetime.fromtimestamp(cfg.get("tokenExpiresAt", 0)).isoformat())
    print("endpoints:", {k: cfg.get(k) for k in ("sessionUrl", "bulkUrl", "certificateUrl")})
    print("mtls:", "yes" if cfg.get("mtls") else "no", "valid" if _mtls_valid(cfg) else "(invalid)")
    print("sequence:", state.get("sequence"))
    print("uploaded readings:", len(state.get("uploaded_times", [])))
    print("pending:", bool(state.get("pending")))
    if state.get("pending"):
        p = state["pending"]
        print("  pending seq:", p["sequence"], "readings:", len(p.get("times", [])))


def cmd_selftest(args):
    p = Provider()
    print("loaded", len(p.keys), "keys")
    # Roundtrip using app keys: craft a response using REK key + HSK key and open it.
    acct = str(uuid.uuid4())
    req_id = str(uuid.uuid4())
    payload = compact_json({"hello": "world"}).encode()
    iv = os.urandom(16)
    encoded = b64url(payload).encode("ascii")
    pad = 16 - len(encoded) % 16
    encoded += bytes([pad]) * pad
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    re_key = p.keys["REK_3670_EF3F_BD95"]
    hs_key = p.keys["HSK_20AC_17F5_2B39"]
    enc = Cipher(algorithms.AES(re_key), modes.CBC(iv)).encryptor()
    ct = enc.update(encoded) + enc.finalize()
    h = {
        "AccountId": acct, "AppInstanceId": str(uuid.uuid4()),
        "EncKey": {"ID": "REK_3670_EF3F_BD95", "IV": b64url(iv)},
        "IsZip": False, "Nonce": str(uuid.uuid4()), "RequestId": req_id,
        "SaltId": "HSK_20AC_17F5_2B39", "SoftwareId": SOFTWARE_ID, "Timestamp": local_timestamp(),
    }
    signed = b64url(compact_json(h).encode()) + "." + b64url(ct)
    sig = hmac256(hs_key, signed.encode())[:16]
    body = json.dumps(signed + "." + b64url(sig))
    got_h, got_plain = p.open_response(body, req_id, acct)
    assert got_plain == payload, (got_plain, payload)
    print("open_response roundtrip OK")
    # Session import + seal roundtrip under PRIVATE keys
    session_enc = os.urandom(32)
    session_sig = os.urandom(32)
    p.session_enc, p.session_sig = session_enc, session_sig
    h2 = p.message_header(acct, str(uuid.uuid4()), str(uuid.uuid4()), session=True)
    wire = p.seal(h2, b"test payload")
    token = json.loads(wire)
    parts = token.split(".")
    hh = json.loads(unb64url(parts[0]).decode())
    assert hh["EncKey"]["ID"] == "PRIVATE" and hh["SaltId"] == "PRIVATE"
    print("seal PRIVATE OK:", token[:50] + "...")
    # data post structure sanity
    groups = {"GlucoseRecord": [glucose_record({"date": int(time.time() * 1000), "sgv": 120, "direction": "Flat", "delta": 0}, "990123456789", int(time.time()))]}
    post = make_post(acct, str(uuid.uuid4()), 1234567890123, groups, "990123456789")
    s = compact_json(post)
    assert len(s) > 100
    print("make_post OK, bytes:", len(s))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)
    login = sub.add_parser("login", help="Dexcom OAuth sign-in")
    login.add_argument("--country", default="US")
    login.add_argument("--locale", default="en-US")
    login.add_argument("--manufacturer", default="Google")
    login.add_argument("--model", default="Pixel 4")
    login.add_argument("--osversion", default="13")
    login.add_argument("--paste", action="store_true", help="don't drive Chrome; print the URL and paste the redirect")
    login.add_argument("--timeout", type=int, default=600, help="seconds to wait for browser sign-in")
    login.set_defaults(func=cmd_login)
    up = sub.add_parser("upload", help="upload new Nightscout readings to Clarity")
    up.add_argument("--batches", type=int, default=None)
    up.add_argument("--dry-run", action="store_true")
    up.add_argument("--nightscout", default=None,
                    help="Nightscout base URL (default: config's nightscout, $NIGHTSCOUT_URL, or http://localhost:1337)")
    up.set_defaults(func=cmd_upload)
    st = sub.add_parser("status", help="show account/upload status")
    st.set_defaults(func=cmd_status)
    test = sub.add_parser("selftest", help="offline crypto sanity checks")
    test.set_defaults(func=cmd_selftest)
    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
