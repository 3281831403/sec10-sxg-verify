"""Signed exchange envelopes.

A document carries the signature header, the request, the payload digest, the
certificate and the verification clock.  The signature header starts with the
sxg1 algorithm and a base64 value, then semicolon separated parameters.

Inspection walks parse, signature, canonical, cert, window, verify and settle.
The first refusing stage ends the walk and a refused document reports no digest.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from urllib.parse import urlsplit

ERROR = "invalid signed exchange"

STAGES = ["parse", "signature", "canonical", "cert", "window", "verify", "settle"]

REQUIRED = ("cert-sha256", "cert-url", "date", "expires", "validity-url")
ALGORITHM = "sxg1"
B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_"
HEX = "0123456789abcdefABCDEF"
HEX_LOWER = "0123456789abcdef"
HOST_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789.-"
SIGN_KEYS = ("cert", "key", "now_ms", "payload", "request", "signature")
SKEW_MS = 5000

PROFILES = {
    "web": {"max_window_ms": 86400000, "min_key_bytes": 16, "require_cert": True},
    "proxy": {"max_window_ms": 604800000, "min_key_bytes": 32, "require_cert": True},
    "lab": {"max_window_ms": 604800000, "min_key_bytes": 8, "require_cert": False},
}
DEFAULT_PROFILE = "web"


def sxg_policy(profile=DEFAULT_PROFILE):
    """Return the caps that an envelope inspected under this profile obeys."""
    if profile not in PROFILES:
        raise ValueError(ERROR)
    entry = PROFILES[profile]
    return {
        "profile": profile,
        "max_window_ms": entry["max_window_ms"],
        "min_key_bytes": entry["min_key_bytes"],
        "require_cert": entry["require_cert"],
    }


def _pairs(pairs):
    table = {}
    for key, value in pairs:
        if key in table:
            raise ValueError(ERROR)
        table[key] = value
    return table


def _https_url(value):
    text = str(value).strip()
    if not 10 <= len(text) <= 256:
        raise ValueError(ERROR)
    parts = urlsplit(text)
    if parts.scheme != "https" or not parts.netloc:
        raise ValueError(ERROR)
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError(ERROR)
    host = (parts.hostname or "").lower()
    if not host or any(ch not in HOST_CHARS for ch in host):
        raise ValueError(ERROR)
    port = parts.port
    if parts.port is not None and not 1 <= parts.port <= 65535:
        raise ValueError(ERROR)
    suffix = "" if port in (None, 443) else ":" + str(port)
    return "https://" + host + suffix + parts.path


def parse_document(document):
    """Read the JSON envelope and the clock."""
    if isinstance(document, (bytes, bytearray)):
        try:
            text = bytes(document).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(ERROR) from exc
    else:
        text = str(document)
    try:
        raw = json.loads(text, object_pairs_hook=_pairs)
    except (json.JSONDecodeError, TypeError) as exc:
        raise ValueError(ERROR) from exc
    if not isinstance(raw, dict) or tuple(sorted(raw)) != SIGN_KEYS:
        raise ValueError(ERROR)
    if not isinstance(raw["signature"], str) or not raw["signature"]:
        raise ValueError(ERROR)
    request = raw["request"]
    if not isinstance(request, dict) or tuple(sorted(request)) != (
        "payload_sha256",
        "url",
    ):
        raise ValueError(ERROR)
    payload = raw["payload"]
    if not isinstance(payload, dict) or tuple(sorted(payload)) != (
        "length",
        "sha256",
    ):
        raise ValueError(ERROR)
    cert = raw["cert"]
    if not isinstance(cert, dict) or tuple(sorted(cert)) != ("origin", "sha256"):
        raise ValueError(ERROR)
    for value in (
        request["url"],
        request["payload_sha256"],
        payload["sha256"],
        cert["origin"],
        cert["sha256"],
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(ERROR)
    if not isinstance(payload["length"], int) or isinstance(payload["length"], bool):
        raise ValueError(ERROR)
    if payload["length"] <= 0:
        raise ValueError(ERROR)
    if not isinstance(raw["now_ms"], int) or isinstance(raw["now_ms"], bool):
        raise ValueError(ERROR)
    if not isinstance(raw["key"], str):
        raise ValueError(ERROR)
    return {
        "signature": raw["signature"],
        "request": {"url": request["url"], "payload_sha256": request["payload_sha256"]},
        "payload": {"sha256": payload["sha256"], "length": payload["length"]},
        "cert": {"origin": cert["origin"], "sha256": cert["sha256"]},
        "now_ms": raw["now_ms"],
        "key": raw["key"],
    }


def parse_signature(text):
    """Split the signature header into the algorithm, value and parameters."""
    raw = str(text).strip()
    if not 8 <= len(raw) <= 8192:
        raise ValueError(ERROR)
    body, separator, rest = raw.partition(";")
    algorithm, dash, value = body.partition("-")
    if algorithm != ALGORITHM or not dash or not value:
        raise ValueError(ERROR)
    core = value.rstrip("=")
    if not core or any(ch not in B64_CHARS for ch in core):
        raise ValueError(ERROR)
    params = []
    if separator:
        for chunk in rest.split(";"):
            chunk = chunk.strip()
            name, equals, val = chunk.partition("=")
            name = name.strip().lower()
            val = val.strip()
            if not equals or not name:
                raise ValueError(ERROR)
            if val.startswith('"') or val.endswith('"'):
                if len(val) < 3 or not (val.startswith('"') and val.endswith('"')):
                    raise ValueError(ERROR)
                val = val[1:-1]
            params.append({"name": name, "value": val})
    return {"algorithm": algorithm, "value": value, "params": params}


def _hex_field(value, size):
    text = str(value)
    if len(text) != size * 2 or any(ch not in HEX_LOWER for ch in text):
        raise ValueError(ERROR)
    return text


def _seconds(value):
    text = str(value)
    if not text or any(ch not in "0123456789" for ch in text):
        raise ValueError(ERROR)
    return int(text)


def _cert_digest(value):
    text = str(value)
    if len(text) != 64 or any(ch not in HEX for ch in text):
        raise ValueError(ERROR)
    return text


def _b64_bytes(value):
    text = str(value)
    core = text.rstrip("=")
    if not core or any(ch not in B64_CHARS for ch in core):
        raise ValueError(ERROR)
    padded = core + "=" * (-len(core) % 4)
    try:
        return base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc


def canonical_params(record):
    """Validate the parameter set of a parsed signature header."""
    table = {}
    for param in record["params"]:
        if param["name"] in table:
            raise ValueError(ERROR)
        table[param["name"]] = param["value"]
    if tuple(sorted(table)) != REQUIRED:
        raise ValueError(ERROR)
    try:
        date = _seconds(table["date"])
        expires = _seconds(table["expires"])
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= date <= 0xFFFFFFFF or not 1 <= expires <= 0xFFFFFFFF:
        raise ValueError(ERROR)
    if expires <= date:
        raise ValueError(ERROR)
    return {
        "value": str(record["value"]),
        "cert-url": _https_url(table["cert-url"]),
        "cert-sha256": _hex_field(table["cert-sha256"], 32),
        "date": date,
        "expires": expires,
        "validity-url": _https_url(table["validity-url"]),
    }


def signing_string(bundle, params):
    """The exact bytes covered by the signature."""
    return "\n".join(
        [
            bundle["request"]["url"],
            bundle["request"]["payload_sha256"],
            params["cert-sha256"],
            str(params["date"]),
            str(params["expires"]),
            params["validity-url"],
        ]
    )


def verify_signature(bundle, params, profile=DEFAULT_PROFILE):
    """Check the certificate binding, the clock and the HMAC."""
    caps = sxg_policy(profile)
    cert = _cert_digest(bundle["cert"]["sha256"])
    if caps["require_cert"] and cert != params["cert-sha256"]:
        raise ValueError(ERROR)
    if bundle["request"]["payload_sha256"] != bundle["payload"]["sha256"]:
        raise ValueError(ERROR)
    key = str(bundle["key"])
    if len(key) % 2 or any(ch not in HEX for ch in key):
        raise ValueError(ERROR)
    raw = bytes.fromhex(key)
    if len(raw) < caps["min_key_bytes"]:
        raise ValueError(ERROR)
    expected = hmac.new(
        raw, signing_string(bundle, params).encode("utf-8"), hashlib.sha256
    ).digest()
    if not hmac.compare_digest(_b64_bytes(params["value"]), expected):
        raise ValueError(ERROR)
    return {
        "cert_sha256": cert,
        "date": params["date"],
        "expires": params["expires"],
        "window_ms": (params["expires"] - params["date"]) * 1000,
        "key_bytes": len(raw),
    }


def envelope_digest(bundle, params):
    """A stable fingerprint of the envelope and its signature parameters."""
    payload = json.dumps(
        {
            "url": bundle["request"]["url"],
            "payload": bundle["payload"]["sha256"],
            "params": {
                "cert-url": params["cert-url"],
                "cert-sha256": params["cert-sha256"],
                "date": params["date"],
                "expires": params["expires"],
                "validity-url": params["validity-url"],
            },
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def inspect_sxg(document, profile=DEFAULT_PROFILE):
    """Run the seven stage walk and report the first refusing stage."""
    caps = sxg_policy(profile)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "profile": profile,
        "envelope": None,
        "checked": None,
        "digest": None,
    }
    attempted = ["parse"]
    try:
        bundle = parse_document(document)
    except ValueError:
        result.update(reason="malformed_envelope", stages=list(attempted))
        return result
    result["stage"] = "signature"
    attempted.append("signature")
    try:
        parsed = parse_signature(bundle["signature"])
    except ValueError:
        result.update(reason="malformed_signature", stages=list(attempted))
        return result
    result["stage"] = "canonical"
    attempted.append("canonical")
    try:
        params = canonical_params(parsed)
    except ValueError:
        result.update(reason="noncanonical_signature", stages=list(attempted))
        return result
    result["stage"] = "cert"
    attempted.append("cert")
    try:
        cert = _cert_digest(bundle["cert"]["sha256"])
    except ValueError:
        result.update(reason="bad_certificate", stages=list(attempted))
        return result
    if caps["require_cert"] and cert != params["cert-sha256"]:
        result.update(reason="cert_mismatch", stages=list(attempted))
        return result
    result["stage"] = "window"
    attempted.append("window")
    window = (params["expires"] - params["date"]) * 1000
    if window > caps["max_window_ms"]:
        result.update(reason="window_too_long", stages=list(attempted))
        return result
    start = params["date"] * 1000 - SKEW_MS
    stop = params["expires"] * 1000
    if bundle["now_ms"] < start:
        result.update(reason="not_yet_valid", stages=list(attempted))
        return result
    if bundle["now_ms"] >= stop:
        result.update(reason="expired", stages=list(attempted))
        return result
    result["stage"] = "verify"
    attempted.append("verify")
    try:
        checked = verify_signature(bundle, params, profile)
    except ValueError:
        result.update(reason="signature_mismatch", stages=list(attempted))
        return result
    result["stage"] = "settle"
    attempted.append("settle")
    result.update(
        state="loaded",
        reason="",
        stages=list(attempted),
        envelope={
            "url": bundle["request"]["url"],
            "payload": bundle["payload"]["sha256"],
            "cert": cert,
            "params": params,
        },
        checked=checked,
        digest=envelope_digest(bundle, params),
    )
    return result