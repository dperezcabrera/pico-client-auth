"""ML-DSA (post-quantum) JWT verification, RFC 9964.

PyJWT does not support ML-DSA, so the compact JWS is parsed here and the
signature is verified with ``cryptography``.
"""

import base64
import json
import re
import time

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa

from .errors import AuthConfigurationError, TokenExpiredError, TokenInvalidError

_PUBLIC_KEYS = {"ML-DSA-65": mldsa.MLDSA65PublicKey, "ML-DSA-87": mldsa.MLDSA87PublicKey}
ALGORITHMS = tuple(_PUBLIC_KEYS)


def b64url_decode(data: str) -> bytes:
    """Strict base64url decode; characters outside the alphabet are an error, not ignored."""
    if not re.fullmatch(r"[A-Za-z0-9_-]*={0,2}", data):
        raise ValueError("invalid base64url data")
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _split_token(token: str) -> tuple[str, str, str]:
    """Split a JWT into its three base64url parts."""
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenInvalidError("Malformed JWT: expected 3 parts")
    return parts[0], parts[1], parts[2]


def _decode_json_part(b64_data: str, label: str) -> dict:
    """Base64url-decode and JSON-parse a JWT segment."""
    try:
        return json.loads(b64url_decode(b64_data))
    except Exception as exc:
        raise TokenInvalidError(f"Invalid JWT {label}: {exc}") from exc


def verify_signature(algorithm: str, signing_input: bytes, signature_b64: str, public_key_bytes: bytes) -> None:
    """Verify an ML-DSA signature (empty context, as RFC 9964 requires)."""
    try:
        key = _PUBLIC_KEYS[algorithm].from_public_bytes(public_key_bytes)
        key.verify(b64url_decode(signature_b64), signing_input)
    except InvalidSignature as exc:
        raise TokenInvalidError("Invalid signature") from exc
    except UnsupportedAlgorithm as exc:
        raise AuthConfigurationError(f"This cryptography build has no {algorithm} (needs OpenSSL 3.5+)") from exc
    except ValueError as exc:
        raise TokenInvalidError(f"Signature verification failed: {exc}") from exc


def _validate_claims(claims: dict, issuer: str, audience: str) -> None:
    """Validate exp, nbf, iss, and aud claims."""
    now = time.time()

    # SECURITY: `exp` is mandatory. A token without it must be rejected rather
    # than treated as non-expiring.
    exp = claims.get("exp")
    if exp is None:
        raise TokenInvalidError("Token missing required 'exp' claim")
    if now > exp:
        raise TokenExpiredError("Token has expired")

    # SECURITY: enforce `nbf` (not-before) when present — reject tokens that
    # are not yet valid.
    nbf = claims.get("nbf")
    if nbf is not None and now < nbf:
        raise TokenInvalidError("Token is not yet valid (nbf)")

    if claims.get("iss") != issuer:
        raise TokenInvalidError(f"Invalid issuer: expected {issuer}, got {claims.get('iss')}")

    token_aud = claims.get("aud")
    if isinstance(token_aud, list):
        if audience not in token_aud:
            raise TokenInvalidError(f"Invalid audience: {audience} not in {token_aud}")
    elif token_aud != audience:
        raise TokenInvalidError(f"Invalid audience: expected {audience}, got {token_aud}")


def decode_and_verify(
    token: str,
    public_key_bytes: bytes,
    algorithm: str,
    issuer: str,
    audience: str,
) -> dict:
    """Decode and verify an ML-DSA signed JWT.

    Args:
        token: The raw JWT string (``header.payload.signature``).
        public_key_bytes: Raw public key bytes for the ML-DSA algorithm.
        algorithm: ``"ML-DSA-65"`` or ``"ML-DSA-87"``.
        issuer: Expected ``iss`` claim value.
        audience: Expected ``aud`` claim value.

    Returns:
        The decoded claims dictionary.

    Raises:
        TokenInvalidError: If the token is malformed, has a bad signature,
            or fails issuer/audience validation.
        TokenExpiredError: If the token has expired.
        AuthConfigurationError: If the ``cryptography`` build lacks ML-DSA.
    """
    if algorithm not in ALGORITHMS:
        raise TokenInvalidError(f"Unsupported PQC algorithm: {algorithm}")

    header_b64, payload_b64, signature_b64 = _split_token(token)

    header = _decode_json_part(header_b64, "header")
    if header.get("alg") != algorithm:
        raise TokenInvalidError(f"Algorithm mismatch: expected {algorithm}, got {header.get('alg')}")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    verify_signature(algorithm, signing_input, signature_b64, public_key_bytes)

    claims = _decode_json_part(payload_b64, "payload")
    _validate_claims(claims, issuer, audience)
    return claims
