"""Issuer keys: sign/verify, persistence and rotation."""

import jwt
import pytest

from pico_client_auth import load_keys

ISS, AUD = "https://auth.example.com", "my-api"
CLAIMS = {"sub": "u", "iss": ISS, "aud": AUD, "exp": 4_000_000_000}


@pytest.mark.parametrize("algorithm", ["ML-DSA-65", "ML-DSA-87", "RS256"])
def test_sign_and_verify(algorithm):
    key = load_keys(algorithm, "")[0]
    token = key.sign(CLAIMS)
    assert jwt.get_unverified_header(token)["kid"] == key.kid == key.jwk["kid"]
    assert key.jwk["alg"] == algorithm
    assert key.verify(token, AUD, ISS)["sub"] == "u"


def test_junk_in_signature_is_rejected():
    key = load_keys("ML-DSA-87", "")[0]
    token = key.sign(CLAIMS)
    with pytest.raises(jwt.PyJWTError):
        key.verify(token[:-8] + "!!" + token[-8:], AUD, ISS)


def test_tampered_payload_is_rejected():
    key = load_keys("ML-DSA-87", "")[0]
    header, _, signature = key.sign(CLAIMS).split(".")
    other = key.sign({**CLAIMS, "sub": "admin"}).split(".")[1]
    with pytest.raises(jwt.InvalidSignatureError):
        key.verify(f"{header}.{other}.{signature}", AUD, ISS)


@pytest.mark.parametrize(
    "overrides,error",
    [
        ({"exp": None}, jwt.MissingRequiredClaimError),
        ({"exp": 1}, jwt.ExpiredSignatureError),
        ({"aud": "other"}, jwt.InvalidAudienceError),
        ({"iss": "other"}, jwt.InvalidIssuerError),
        ({"nbf": 4_000_000_000}, jwt.ImmatureSignatureError),
    ],
)
def test_claims_are_checked(overrides, error):
    key = load_keys("ML-DSA-87", "")[0]
    claims = {k: v for k, v in {**CLAIMS, **overrides}.items() if v is not None}
    with pytest.raises(error):
        key.verify(key.sign(claims), AUD, ISS)


def test_persisted_keys_survive_and_rotate(tmp_path):
    first = load_keys("ML-DSA-87", str(tmp_path))[0]
    assert load_keys("ML-DSA-87", str(tmp_path))[0].kid == first.kid
    assert (tmp_path / "signing.pem").stat().st_mode & 0o777 == 0o600

    (tmp_path / "signing.pem").rename(tmp_path / "previous.pem")
    signing, previous = load_keys("ML-DSA-87", str(tmp_path))
    assert previous.kid == first.kid != signing.kid


def test_key_of_another_algorithm_fails_fast(tmp_path):
    load_keys("RS256", str(tmp_path))
    with pytest.raises(ValueError, match="is a RS256 key"):
        load_keys("ML-DSA-87", str(tmp_path))


def test_unsupported_algorithm():
    with pytest.raises(ValueError, match="unsupported token algorithm"):
        load_keys("HS256", "")
