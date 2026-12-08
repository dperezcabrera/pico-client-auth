"""Tests for pqc_jwt module (ML-DSA JWT decode and verification)."""

import time
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

from pico_client_auth.errors import TokenExpiredError, TokenInvalidError
from pico_client_auth.pqc_jwt import _validate_claims, b64url_decode, decode_and_verify


class TestValidMLDSA65:
    def test_valid_token_decodes(self, mldsa65_keypair, make_pqc_token):
        public_key, secret_key = mldsa65_keypair
        token = make_pqc_token(secret_key, algorithm="ML-DSA-65", kid="pqc-key-65")
        claims = decode_and_verify(token, public_key, "ML-DSA-65", "https://auth.example.com", "my-api")
        assert claims["sub"] == "user-123"
        assert claims["email"] == "user@example.com"
        assert claims["role"] == "admin"
        assert claims["org_id"] == "org-1"


class TestValidMLDSA87:
    def test_valid_token_decodes(self, mldsa87_keypair, make_pqc_token):
        public_key, secret_key = mldsa87_keypair
        token = make_pqc_token(secret_key, algorithm="ML-DSA-87", kid="pqc-key-87")
        claims = decode_and_verify(token, public_key, "ML-DSA-87", "https://auth.example.com", "my-api")
        assert claims["sub"] == "user-123"
        assert claims["iss"] == "https://auth.example.com"


class TestExpiredToken:
    def test_expired_token_raises(self, mldsa65_keypair, make_pqc_token):
        public_key, secret_key = mldsa65_keypair
        token = make_pqc_token(secret_key, expires_delta=timedelta(seconds=-60))
        with pytest.raises(TokenExpiredError, match="expired"):
            decode_and_verify(token, public_key, "ML-DSA-65", "https://auth.example.com", "my-api")


class TestBadSignature:
    def test_wrong_key_raises(self, mldsa65_keypair, make_pqc_token):
        _, secret_key = mldsa65_keypair
        token = make_pqc_token(secret_key)

        # Verify against a different key pair
        other_pub = mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes_raw()

        with pytest.raises(TokenInvalidError):
            decode_and_verify(token, other_pub, "ML-DSA-65", "https://auth.example.com", "my-api")


class TestWrongAudience:
    def test_wrong_audience_raises(self, mldsa65_keypair, make_pqc_token):
        public_key, secret_key = mldsa65_keypair
        token = make_pqc_token(secret_key)
        with pytest.raises(TokenInvalidError, match="audience"):
            decode_and_verify(token, public_key, "ML-DSA-65", "https://auth.example.com", "wrong-audience")


class TestWrongIssuer:
    def test_wrong_issuer_raises(self, mldsa65_keypair, make_pqc_token):
        public_key, secret_key = mldsa65_keypair
        token = make_pqc_token(secret_key)
        with pytest.raises(TokenInvalidError, match="issuer"):
            decode_and_verify(token, public_key, "ML-DSA-65", "https://wrong-issuer.com", "my-api")


class TestUnsupportedAlgorithm:
    def test_unsupported_algorithm_raises(self, mldsa65_keypair, make_pqc_token):
        public_key, secret_key = mldsa65_keypair
        token = make_pqc_token(secret_key)
        with pytest.raises(TokenInvalidError, match="Unsupported PQC algorithm"):
            decode_and_verify(token, public_key, "ML-DSA-44", "https://auth.example.com", "my-api")


class TestMalformedToken:
    def test_missing_parts_raises(self, mldsa65_keypair):
        public_key, _ = mldsa65_keypair
        with pytest.raises(TokenInvalidError, match="Malformed JWT"):
            decode_and_verify("not.a-valid-token", public_key, "ML-DSA-65", "https://auth.example.com", "my-api")


ISS, AUD = "https://auth.example.com", "my-api"


class TestRejections:
    def test_tampered_payload(self, mldsa65_keypair, make_pqc_token):
        public_key, secret_key = mldsa65_keypair
        header, _, signature = make_pqc_token(secret_key).split(".")
        _, other_payload, _ = make_pqc_token(secret_key, sub="someone-else").split(".")
        with pytest.raises(TokenInvalidError, match="Invalid signature"):
            decode_and_verify(f"{header}.{other_payload}.{signature}", public_key, "ML-DSA-65", ISS, AUD)

    def test_header_algorithm_mismatch(self, mldsa65_keypair, make_pqc_token):
        public_key, secret_key = mldsa65_keypair
        with pytest.raises(TokenInvalidError, match="Algorithm mismatch"):
            decode_and_verify(make_pqc_token(secret_key), public_key, "ML-DSA-87", ISS, AUD)

    def test_public_key_of_wrong_size(self, mldsa65_keypair, make_pqc_token):
        _, secret_key = mldsa65_keypair
        with pytest.raises(TokenInvalidError, match="verification failed"):
            decode_and_verify(make_pqc_token(secret_key), b"short", "ML-DSA-65", ISS, AUD)

    def test_junk_in_signature_is_not_ignored(self, mldsa65_keypair, make_pqc_token):
        public_key, secret_key = mldsa65_keypair
        token = make_pqc_token(secret_key)
        with pytest.raises(TokenInvalidError):
            decode_and_verify(token[:-8] + "!!" + token[-8:], public_key, "ML-DSA-65", ISS, AUD)

    def test_strict_base64url(self):
        assert b64url_decode("YWJj") == b"abc"
        with pytest.raises(ValueError):
            b64url_decode("YW.Jj")


class TestClaims:
    def _claims(self, **overrides):
        return {"iss": ISS, "aud": AUD, "exp": time.time() + 60, **overrides}

    def test_exp_is_mandatory(self):
        claims = self._claims()
        del claims["exp"]
        with pytest.raises(TokenInvalidError, match="exp"):
            _validate_claims(claims, ISS, AUD)

    def test_not_yet_valid(self):
        with pytest.raises(TokenInvalidError, match="nbf"):
            _validate_claims(self._claims(nbf=time.time() + 60), ISS, AUD)

    def test_audience_list(self):
        _validate_claims(self._claims(aud=[AUD, "other"]), ISS, AUD)
        with pytest.raises(TokenInvalidError, match="audience"):
            _validate_claims(self._claims(aud=["other"]), ISS, AUD)
