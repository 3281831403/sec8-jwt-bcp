"""Public smoke tests for token acceptance."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from jwtbcp import (
    b64url_decode,
    b64url_encode,
    check_claims,
    check_header,
    parse_token,
    validate,
)

NOW = 1_700_000_000


def encode(value):
    return base64.urlsafe_b64encode(
        json.dumps(value, separators=(",", ":")).encode("utf-8")
    ).decode("ascii").rstrip("=")


def header(**overrides):
    value = {"alg": "HS256", "typ": "JWT", "kid": "k-1"}
    value.update(overrides)
    return value


def claims(**overrides):
    value = {
        "iss": "https://issuer.example.test",
        "aud": "app",
        "sub": "u-42",
        "iat": NOW - 100,
        "exp": NOW + 600,
    }
    value.update(overrides)
    return value


def policy(**overrides):
    value = {
        "algs": ["HS256"],
        "typ": "JWT",
        "issuer": "https://issuer.example.test",
        "audience": "app",
        "now": NOW,
        "leeway": 30,
        "max_lifetime": 3600,
    }
    value.update(overrides)
    return value


def jwks():
    return [
        {
            "kty": "oct",
            "kid": "k-1",
            "k": "secret-1",
            "alg": "HS256",
            "use": "sig",
        }
    ]


def mint(head=None, body=None, secret="secret-1"):
    head = header() if head is None else head
    body = claims() if body is None else body
    signing = encode(head) + "." + encode(body)
    signature = hmac.new(secret.encode("utf-8"), signing.encode("ascii"), hashlib.sha256).digest()
    return signing + "." + base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")


def test_segments_use_the_url_safe_alphabet_without_padding():
    raw = b"\xfb\x1f\x00"
    segment = b64url_encode(raw)
    assert b64url_decode(segment) == raw
    for bad in (segment + "=", "ab+/", "", "a b"):
        with pytest.raises(ValueError):
            b64url_decode(bad)


def test_compact_serialisation_is_three_json_objects():
    token = mint()
    parsed = parse_token(token)
    assert parsed["alg"] == "HS256"
    assert parsed["kid"] == "k-1"
    first, second, third = token.split(".")
    for bad in (
        token + "." + third,
        first + "." + second,
        token + " ",
        "....",
    ):
        with pytest.raises(ValueError):
            parse_token(bad)
    repeated = (
        b64url_encode(b'{"alg":"HS256","kid":"k-1","kid":"k-2"}') + "." + second + "." + third
    )
    with pytest.raises(ValueError):
        parse_token(repeated)


def test_header_rules_are_literal():
    assert check_header(header(), policy())["ok"] is True
    assert check_header(header(alg="RS256"), policy())["reason"] == "alg"
    assert check_header(header(alg="none"), policy())["reason"] == "alg"
    assert check_header(header(typ="jwt"), policy())["reason"] == "typ"
    assert check_header(header(crit=["exp"]), policy())["reason"] == "crit"
    assert check_header(header(jku="https://keys.example.test"), policy())["reason"] == "key_ref"


def test_signature_covers_header_and_payload():
    token = mint()
    result = validate(token, policy(), jwks())
    assert result["ok"] is True
    assert result["key_id"] == "k-1"
    forged = token.split(".")
    forged[1] = encode(dict(claims(), sub="u-99"))
    assert validate(".".join(forged), policy(), jwks())["reason"] == "signature"


def test_claim_binding_is_exact_and_time_bounded():
    assert check_claims(claims(), policy())["ok"] is True
    assert check_claims(claims(aud=["ops", "app"]), policy())["ok"] is True
    assert check_claims(claims(aud="app-evil"), policy())["reason"] == "aud"
    assert check_claims(claims(iss="https://issuer.example.test.evil"), policy())["reason"] == "iss"
    assert check_claims(claims(exp=NOW - 30), policy())["reason"] == "exp"
    assert check_claims(claims(exp=NOW - 29), policy())["ok"] is True
    assert check_claims(claims(nbf=NOW + 31), policy())["reason"] == "nbf"