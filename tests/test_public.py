"""Public smoke tests for signed exchange envelopes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from sxgverify import (
    STAGES,
    canonical_params,
    envelope_digest,
    inspect_sxg,
    parse_document,
    parse_signature,
    signing_string,
    sxg_policy,
    verify_signature,
)

URL = "https://publisher.example/article"
PAYLOAD = "aa" * 32
CERT_HASH = "cd" * 32
CERT_ORIGIN = "https://cert.example"
CERT_URL = "https://cert.example/chain"
VALIDITY = "https://cert.example/validity"
DATE = 1_700_000_000
EXPIRES = DATE + 3600
NOW_MS = (DATE + 60) * 1000
KEY = "ab" * 16


def signature_value(url=URL, payload=PAYLOAD, cert=CERT_HASH, date=DATE, expires=EXPIRES,
                    validity=VALIDITY, key=KEY):
    text = "\n".join([url, payload, cert, str(date), str(expires), validity])
    mac = hmac.new(bytes.fromhex(key), text.encode("utf-8"), hashlib.sha256).digest()
    return base64.b64encode(mac).decode("ascii").rstrip("=")


def header(url=URL, payload=PAYLOAD, cert=CERT_HASH, date=DATE, expires=EXPIRES,
           validity=VALIDITY, key=KEY):
    return (
        "sxg1-"
        + signature_value(url, payload, cert, date, expires, validity, key)
        + ';cert-url="'
        + CERT_URL
        + '";cert-sha256='
        + cert
        + ";date="
        + str(date)
        + ";expires="
        + str(expires)
        + ';validity-url="'
        + VALIDITY
        + '"'
    )


def envelope(signature=None, url=URL, payload=PAYLOAD, body=PAYLOAD, cert=CERT_HASH,
             body_cert=None, date=DATE, expires=EXPIRES, now=NOW_MS, key=KEY,
             length=1024, validity=VALIDITY):
    if signature is None:
        signature = header(url, payload, cert, date, expires, validity, key)
    return json.dumps(
        {
            "signature": signature,
            "request": {"url": url, "payload_sha256": payload},
            "payload": {"sha256": body, "length": length},
            "cert": {"origin": CERT_ORIGIN, "sha256": body_cert or cert},
            "now_ms": now,
            "key": key,
        },
        sort_keys=True,
    )


def test_policy_caps_follow_the_profile() -> None:
    web = sxg_policy()
    assert web["profile"] == "web"
    assert (web["max_window_ms"], web["min_key_bytes"]) == (86400000, 16)
    assert web["require_cert"] is True
    proxy = sxg_policy("proxy")
    assert (proxy["max_window_ms"], proxy["min_key_bytes"]) == (604800000, 32)
    lab = sxg_policy("lab")
    assert lab["require_cert"] is False
    assert lab["min_key_bytes"] == 8
    for bad in ("WEB", "", "mesh"):
        with pytest.raises(ValueError):
            sxg_policy(bad)


def test_envelope_shape_and_signature_padding() -> None:
    parsed = parse_document(envelope())
    assert parsed["request"]["url"] == URL
    assert parsed["payload"] == {"sha256": PAYLOAD, "length": 1024}
    assert parsed["cert"]["origin"] == CERT_ORIGIN
    duplicate = (
        '{"signature": "sxg1-aa", "signature": "sxg1-bb", "request": {"url": "https://a.example",'
        ' "payload_sha256": "' + PAYLOAD + '"}, "payload": {"sha256": "' + PAYLOAD + '",'
        ' "length": 1}, "cert": {"origin": "https://c.example", "sha256": "' + CERT_HASH + '"},'
        ' "now_ms": 1, "key": "' + KEY + '"}'
    )
    with pytest.raises(ValueError):
        parse_document(duplicate)
    for bad in (
        '{"signature": "sxg1-aa"}',
        envelope(length=0),
        envelope(now=True),
        envelope().replace(chr(34) + "key" + chr(34) + ": " + chr(34) + KEY + chr(34), chr(34) + "key" + chr(34) + ": 7"),
        '{"signature": "sxg1-aa", "request": {"url": "https://a.example"},'
        ' "payload": {"sha256": "' + PAYLOAD + '", "length": 1},'
        ' "cert": {"origin": "https://c.example", "sha256": "' + CERT_HASH + '"},'
        ' "now_ms": 1, "key": "' + KEY + '"}',
    ):
        with pytest.raises(ValueError):
            parse_document(bad)
    padded = header().replace("sxg1-", "sxg1-", 1)
    padded_value = signature_value() + "=="
    padded_doc = envelope(signature=padded.replace(signature_value(), padded_value))
    assert inspect_sxg(padded_doc)["state"] == "loaded"
    assert inspect_sxg(envelope())["state"] == "loaded"
    assert inspect_sxg(envelope())["stages"] == STAGES


def test_signature_parameters_are_canonical() -> None:
    parsed = parse_signature(header())
    assert parsed["algorithm"] == "sxg1"
    params = {item["name"]: item["value"] for item in parsed["params"]}
    assert params["cert-url"] == CERT_URL
    assert params["date"] == str(DATE)
    canonical = canonical_params(parsed)
    assert canonical["cert-url"] == CERT_URL
    assert canonical["validity-url"] == VALIDITY
    assert canonical["date"] == DATE
    assert canonical["expires"] == EXPIRES
    assert canonical["cert-sha256"] == CERT_HASH
    twice = (
        "sxg1-"
        + signature_value()
        + ';cert-url="'
        + CERT_URL
        + '";cert-url="'
        + CERT_URL
        + '";cert-sha256='
        + CERT_HASH
        + ";date="
        + str(DATE)
        + ";expires="
        + str(EXPIRES)
        + ';validity-url="'
        + VALIDITY
        + '"'
    )
    with pytest.raises(ValueError):
        canonical_params(parse_signature(twice))
    for bad in (
        "sxg1-" + signature_value() + ';cert-sha256=' + CERT_HASH,
        "sxg1-" + signature_value() + ';cert-url="http://cert.example/chain"',
        "sxg1-" + signature_value() + ';cert-url="' + CERT_URL + '";cert-sha256=zz',
        header(expires=DATE),
        "sxgb1-aa;cert-url=\"https://a.example\"",
    ):
        with pytest.raises(ValueError):
            canonical_params(parse_signature(bad))


def test_window_limits_follow_the_clock() -> None:
    assert inspect_sxg(envelope())["state"] == "loaded"
    assert inspect_sxg(envelope(now=EXPIRES * 1000))["reason"] == "expired"
    assert inspect_sxg(envelope(now=EXPIRES * 1000))["stage"] == "window"
    assert inspect_sxg(envelope(now=(DATE - 60) * 1000))["reason"] == "not_yet_valid"
    assert inspect_sxg(envelope(now=DATE * 1000 - 3000))["state"] == "loaded"
    long_window = envelope(expires=DATE + 3 * 24 * 3600, now=NOW_MS, key="cd" * 32)
    assert inspect_sxg(long_window)["reason"] == "window_too_long"
    assert inspect_sxg(long_window, "proxy")["state"] == "loaded"
    assert inspect_sxg(long_window, "proxy")["checked"]["expires"] == DATE + 3 * 24 * 3600


def test_certificate_payload_and_digest_are_enforced() -> None:
    assert inspect_sxg(envelope())["state"] == "loaded"
    mismatch = inspect_sxg(envelope(body_cert="ef" * 32))
    assert mismatch["stage"] == "cert"
    assert mismatch["reason"] == "cert_mismatch"
    assert mismatch["digest"] is None
    tampered = inspect_sxg(envelope(body="bb" * 32))
    assert tampered["stage"] == "verify"
    assert tampered["reason"] == "signature_mismatch"
    bundle = parse_document(envelope())
    params = canonical_params(parse_signature(bundle["signature"]))
    text = signing_string(bundle, params)
    assert text.split("\n")[0] == URL
    assert text.split("\n")[-1] == VALIDITY
    assert verify_signature(bundle, params)["key_bytes"] == 16
    weak = envelope(key="ab" * 8)
    assert inspect_sxg(weak)["reason"] == "signature_mismatch"
    assert inspect_sxg(weak, "lab")["state"] == "loaded"
    first = envelope_digest(bundle, params)
    other = inspect_sxg(envelope(url="https://publisher.example/other"))
    assert first != other["digest"]
    assert len(first) == 64