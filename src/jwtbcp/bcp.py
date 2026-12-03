"""Token acceptance under the JOSE best current practice profile.

A relying party receives a compact serialisation, picks the verification key
from its published set, checks the signature and then evaluates the claims
against a local acceptance policy.  The profile is deliberately narrow: no
unsecured tokens, no remote key references, no extension headers, exact issuer
and audience matching, and a bounded assertion lifetime.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re

ALGORITHMS = ("HS256", "HS384", "HS512", "RS256")
FAMILY = {"HS256": "oct", "HS384": "oct", "HS512": "oct", "RS256": "RSA"}
DIGEST = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
CRITICAL = ()
# DER prefix for a PKCS#1 v1.5 DigestInfo carrying a SHA-256 digest.
PKCS1_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")
REMOTE_REFERENCES = ("jku", "x5u", "jwk", "x5c")

# Unpadded base64url only: the standard alphabet (+/), padding (=) and every
# other character are outside this set and therefore rejected.
_SEGMENT = re.compile(r"[A-Za-z0-9_-]+")


class _DuplicateMember(ValueError):
    """Raised when a JSON object repeats a member name."""


def _no_duplicates(pairs):
    seen = set()
    folded = {}
    for name, value in pairs:
        if name in seen:
            raise _DuplicateMember("duplicate member %r" % (name,))
        seen.add(name)
        folded[name] = value
    return folded


def _reject_constant(name):
    raise ValueError("non-finite number %s" % (name,))


def _loads(text):
    # A repeated member is its own rejection reason, so report it through a
    # dedicated exception and never let a later value overwrite an earlier one.
    return json.loads(
        text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant
    )


def _bad(reason):
    return {"ok": False, "reason": reason}


def _result(reason):
    return {
        "ok": False,
        "reason": reason,
        "claims": None,
        "key_id": None,
        "fingerprint": None,
    }


def b64url_encode(raw):
    """Encode bytes as unpadded base64url text."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("payload must be bytes")
    return base64.urlsafe_b64encode(bytes(raw)).decode("ascii").rstrip("=")


def b64url_decode(segment):
    """Decode one unpadded base64url segment, refusing every other alphabet."""
    if not isinstance(segment, str):
        raise ValueError("segment must be text")
    if _SEGMENT.fullmatch(segment) is None:
        raise ValueError("segment is not url safe")
    if len(segment) % 4 == 1:
        raise ValueError("segment length is not decodable")
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError("segment is not decodable") from exc


def _object(text, label):
    if not isinstance(text, str):
        raise ValueError("%s must be text" % label)
    try:
        value = _loads(text)
    except _DuplicateMember:
        raise
    except (ValueError, RecursionError) as exc:
        raise ValueError("%s is not json: %s" % (label, exc)) from exc
    if not isinstance(value, dict):
        raise ValueError("%s must be a json object" % label)
    return value


def _text(raw, label):
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not utf-8" % label) from exc


def parse_token(token):
    """Split, decode and structurally validate one compact serialisation."""
    if not isinstance(token, str) or not token:
        raise ValueError("token must be text")
    if token.strip() != token:
        raise ValueError("token must not carry surrounding space")
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("token must have three segments")
    header = _object(_text(b64url_decode(parts[0]), "header"), "header")
    claims = _object(_text(b64url_decode(parts[1]), "payload"), "payload")
    signature = b64url_decode(parts[2])
    return {
        "header": header,
        "claims": claims,
        "signing_input": (parts[0] + "." + parts[1]).encode("ascii"),
        "signature": signature,
        # Presence and value of "alg" is a header-stage concern, not shape.
        "alg": header.get("alg"),
        "kid": header.get("kid"),
    }


def check_header(header, policy):
    """Apply the header rules of the profile."""
    if not isinstance(header, dict):
        raise ValueError("header must be a mapping")
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    algorithm = header.get("alg")
    # No case folding may ever let one spelling of "none" into the allow list.
    if not isinstance(algorithm, str) or not algorithm or algorithm.lower() == "none":
        return _bad("alg")
    allowed = policy.get("algs", ("RS256",))
    if not isinstance(allowed, (list, tuple)) or not allowed:
        raise ValueError("policy algs must be a non-empty sequence")
    # Allow-list membership is literal: no case folding, no prefix matching.
    if not any(isinstance(entry, str) and entry == algorithm for entry in allowed):
        return _bad("alg")
    required_typ = policy.get("typ")
    if required_typ is not None and header.get("typ") != required_typ:
        return _bad("typ")
    if "crit" in header and header["crit"] != []:
        return _bad("crit")
    for reference in REMOTE_REFERENCES:
        if reference in header:
            return _bad("key_ref")
    return {"ok": True, "reason": None}


def select_key(header, jwks):
    """Pick the unique verification key the header points at."""
    if not isinstance(header, dict):
        raise ValueError("header must be a mapping")
    if not isinstance(jwks, (list, tuple)):
        raise ValueError("key set must be a sequence")
    kid = header.get("kid")
    algorithm = header.get("alg")
    family = FAMILY.get(algorithm)
    matches = []
    if isinstance(kid, str) and kid and family is not None:
        for entry in jwks:
            if not isinstance(entry, dict):
                continue
            if entry.get("kid") != kid:
                continue
            if "use" in entry and entry["use"] != "sig":
                continue
            if entry.get("kty") != family:
                continue
            if "alg" in entry and entry["alg"] != algorithm:
                continue
            matches.append(entry)
    if len(matches) != 1:
        return {"ok": False, "reason": "key", "key": None}
    return {"ok": True, "reason": None, "key": matches[0]}


def _rsa_material(key):
    modulus = key.get("n")
    if isinstance(modulus, str):
        try:
            modulus = int(modulus, 16)
        except ValueError as exc:
            raise ValueError("rsa modulus is not hexadecimal") from exc
    exponent = key.get("e", 65537)
    if isinstance(exponent, str):
        try:
            exponent = int(exponent, 16)
        except ValueError as exc:
            raise ValueError("rsa exponent is not hexadecimal") from exc
    if isinstance(modulus, bool) or not isinstance(modulus, int) or modulus < 3:
        raise ValueError("rsa modulus is not usable")
    if isinstance(exponent, bool) or not isinstance(exponent, int) or exponent < 3:
        raise ValueError("rsa exponent is not usable")
    return modulus, exponent


def verify_signature(signing_input, signature, key, algorithm):
    """Verify one signature over the exact signing input."""
    if not isinstance(signing_input, (bytes, bytearray)):
        raise ValueError("signing input must be bytes")
    if not isinstance(signature, (bytes, bytearray)):
        raise ValueError("signature must be bytes")
    if not isinstance(key, dict):
        raise ValueError("key must be a mapping")
    digest = DIGEST.get(algorithm)
    if digest is not None:
        secret = key.get("k")
        if not isinstance(secret, str) or not secret:
            raise ValueError("hmac key needs octet material")
        expected = hmac.new(secret.encode("utf-8"), bytes(signing_input), digest).digest()
        return hmac.compare_digest(expected, bytes(signature))
    if algorithm == "RS256":
        modulus, exponent = _rsa_material(key)
        size = (modulus.bit_length() + 7) // 8
        if len(signature) != size:
            return False
        integer = int.from_bytes(bytes(signature), "big")
        if integer >= modulus:
            return False
        recovered = pow(integer, exponent, modulus)
        try:
            block = recovered.to_bytes(size, "big")
        except OverflowError:
            return False
        if block[0] != 0x00 or block[1] != 0x01:
            return False
        body = block[2:]
        separator = body.find(b"\x00")
        if separator < 8:
            return False
        if body[:separator] != b"\xff" * separator:
            return False
        expected = PKCS1_SHA256 + hashlib.sha256(bytes(signing_input)).digest()
        return hmac.compare_digest(body[separator + 1 :], expected)
    raise ValueError("algorithm is not supported")


def _integer(value):
    return isinstance(value, int) and not isinstance(value, bool)


def check_claims(claims, policy):
    """Evaluate issuer, audience and the three time claims."""
    if not isinstance(claims, dict):
        raise ValueError("claims must be a mapping")
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    now = policy.get("now")
    if not _integer(now):
        raise ValueError("policy needs an integer now")
    leeway = policy.get("leeway", 0)
    if not _integer(leeway) or leeway < 0:
        raise ValueError("leeway must be a non-negative integer")
    lifetime = policy.get("max_lifetime")
    if not _integer(lifetime) or lifetime < 1:
        raise ValueError("max_lifetime must be a positive integer")
    if claims.get("iss") != policy.get("issuer"):
        return _bad("iss")
    audience = policy.get("audience")
    claimed = claims.get("aud")
    if isinstance(claimed, str):
        if claimed != audience:
            return _bad("aud")
    elif isinstance(claimed, list):
        if not claimed:
            return _bad("aud")
        if not any(isinstance(item, str) and item == audience for item in claimed):
            return _bad("aud")
    else:
        return _bad("aud")
    expires = claims.get("exp")
    issued = claims.get("iat")
    if not _integer(expires):
        return _bad("exp")
    if now >= expires + leeway:
        return _bad("exp")
    not_before = claims.get("nbf")
    if not_before is not None:
        if not _integer(not_before):
            return _bad("nbf")
        if now + leeway < not_before:
            return _bad("nbf")
    if not _integer(issued):
        return _bad("iat")
    if issued > now + leeway:
        return _bad("iat")
    if expires <= issued or expires - issued > lifetime:
        return _bad("lifetime")
    return {"ok": True, "reason": None}


def fingerprint(claims):
    """Fold one claim set into a stable identifier."""
    if not isinstance(claims, dict):
        raise ValueError("claims must be a mapping")
    canonical = json.dumps(
        dict(claims), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def validate(token, policy, jwks):
    """Run the acceptance pipeline and report the first failing stage."""
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    if not isinstance(jwks, (list, tuple)):
        raise ValueError("key set must be a sequence")
    try:
        parsed = parse_token(token)
    except _DuplicateMember:
        return _result("duplicate")
    except (ValueError, RecursionError):
        return _result("shape")
    header = check_header(parsed["header"], policy)
    if not header["ok"]:
        return _result(header["reason"])
    choice = select_key(parsed["header"], jwks)
    if not choice["ok"]:
        return _result("key")
    # The signature is verified before any claim is inspected so that a forged
    # token never learns why its claims would have been rejected.
    try:
        verified = verify_signature(
            parsed["signing_input"], parsed["signature"], choice["key"], parsed["alg"]
        )
    except (ValueError, TypeError, KeyError, OverflowError):
        verified = False
    if not verified:
        return _result("signature")
    claims = check_claims(parsed["claims"], policy)
    if not claims["ok"]:
        return _result(claims["reason"])
    return {
        "ok": True,
        "reason": None,
        "claims": dict(parsed["claims"]),
        "key_id": parsed["kid"],
        "fingerprint": fingerprint(parsed["claims"]),
    }
