"""Token signing keys for issuers: algorithms, JWK form, persistence and rotation."""

import base64
import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, rsa

from . import pqc_jwt
from .errors import TokenInvalidError

_MLDSA = {"ML-DSA-65": mldsa.MLDSA65PrivateKey, "ML-DSA-87": mldsa.MLDSA87PrivateKey}
_ALGORITHMS = (*_MLDSA, "RS256")
_SIGNING_FILE = "signing.pem"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_json(value: dict) -> str:
    return _b64url(json.dumps(value, separators=(",", ":")).encode())


def _algorithm_of(private_key: Any) -> str:
    if isinstance(private_key, rsa.RSAPrivateKey):
        return "RS256"
    for algorithm, key_class in _MLDSA.items():
        if isinstance(private_key, key_class):
            return algorithm
    raise ValueError(f"unsupported signing key type: {type(private_key).__name__}")


def _public_members(private_key: Any, algorithm: str) -> dict:
    """The members RFC 7638 hashes into the key id."""
    public_key = private_key.public_key()
    if algorithm == "RS256":
        numbers = public_key.public_numbers()
        n, e = (_b64url(v.to_bytes((v.bit_length() + 7) // 8, "big")) for v in (numbers.n, numbers.e))
        return {"kty": "RSA", "n": n, "e": e}
    return {"kty": "AKP", "alg": algorithm, "pub": _b64url(public_key.public_bytes_raw())}


class SigningKey:
    """One private key; the key, never the token, decides the algorithm."""

    def __init__(self, private_key: Any):
        self._private_key = private_key
        self.algorithm = _algorithm_of(private_key)
        members = _public_members(private_key, self.algorithm)
        canonical = json.dumps(members, separators=(",", ":"), sort_keys=True).encode()
        self.kid = _b64url(hashlib.sha256(canonical).digest())
        self.jwk = {**members, "kid": self.kid, "alg": self.algorithm, "use": "sig"}

    def sign(self, claims: dict) -> str:
        if self.algorithm == "RS256":
            return jwt.encode(claims, self._private_key, algorithm="RS256", headers={"kid": self.kid})
        header = {"alg": self.algorithm, "typ": "JWT", "kid": self.kid}
        signing_input = f"{_b64url_json(header)}.{_b64url_json(claims)}"
        return f"{signing_input}.{_b64url(self._private_key.sign(signing_input.encode()))}"

    def verify(self, token: str, audience: str, issuer: str) -> dict:
        """Claims of a token signed by this key; raises ``jwt.PyJWTError``."""
        public_key = self._private_key.public_key()
        checks: dict[str, Any] = {"require": ["exp"]}
        if self.algorithm == "RS256":
            return jwt.decode(token, public_key, algorithms=["RS256"], audience=audience, issuer=issuer, options=checks)

        # PyJWT has no ML-DSA: check the signature here, then let it check the claims.
        if jwt.get_unverified_header(token).get("alg") != self.algorithm:
            raise jwt.InvalidAlgorithmError("token algorithm does not match its key")
        signing_input, _, signature = token.rpartition(".")
        try:
            raw_key = public_key.public_bytes_raw()
            pqc_jwt.verify_signature(self.algorithm, signing_input.encode(), signature, raw_key)
        except TokenInvalidError as exc:
            raise jwt.InvalidSignatureError("Signature verification failed") from exc
        checks |= {"verify_signature": False, "verify_exp": True, "verify_nbf": True}
        checks |= {"verify_aud": True, "verify_iss": True}
        return jwt.decode(token, options=checks, audience=audience, issuer=issuer)


def _generate(algorithm: str) -> Any:
    if algorithm == "RS256":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return _MLDSA[algorithm].generate()


def _read(path: Path) -> SigningKey:
    return SigningKey(serialization.load_pem_private_key(path.read_bytes(), password=None))


def _create_once(path: Path, algorithm: str) -> None:
    """Write a new key atomically, mode 0600; a replica that got there first wins."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    pem = _generate(algorithm).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    handle, temporary = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(pem)
        os.link(temporary, path)
    except FileExistsError:
        pass
    finally:
        os.unlink(temporary)


def load_keys(algorithm: str, key_dir: str) -> list[SigningKey]:
    """The signing key first, then the keys that are only accepted for verification.

    Without ``key_dir`` the key lives in memory. With it, ``signing.pem`` signs
    and every other ``*.pem`` stays published until the operator removes it.
    """
    if algorithm not in _ALGORITHMS:
        raise ValueError(f"unsupported token algorithm: {algorithm}")
    if not key_dir:
        return [SigningKey(_generate(algorithm))]

    signing_path = Path(key_dir) / _SIGNING_FILE
    if not signing_path.exists():
        _create_once(signing_path, algorithm)
    signing = _read(signing_path)
    if signing.algorithm != algorithm:
        raise ValueError(
            f"{signing_path} is a {signing.algorithm} key but the configured algorithm is {algorithm}; "
            f"rename it (it stays valid for verification) or change the algorithm"
        )
    others = sorted(p for p in signing_path.parent.glob("*.pem") if p != signing_path)
    return [signing, *(_read(p) for p in others)]
