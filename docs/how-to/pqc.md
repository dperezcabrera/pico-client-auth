# How to Enable Post-Quantum (ML-DSA) JWT Verification

This guide covers enabling ML-DSA-65 and ML-DSA-87 post-quantum signature verification in pico-client-auth.

---

## Nothing to Install

`cryptography >= 48` is a regular dependency and its wheels include ML-DSA, so there is no C library to build. The `pqc` extra is now empty and only kept so existing `pip install pico-client-auth[pqc]` commands keep working. If your `cryptography` was built against an OpenSSL older than 3.5, ML-DSA tokens raise `AuthConfigurationError`.

---

## Step 1: Serve ML-DSA Keys via JWKS

Keys use the `AKP` key type from [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964):

```json
{
  "keys": [
    {
      "kty": "AKP",
      "kid": "pqc-key-1",
      "alg": "ML-DSA-87",
      "pub": "<base64url-encoded raw public key bytes>"
    }
  ]
}
```

`kty` must be `AKP` and `alg` must equal the token header, otherwise the token is rejected.

| Algorithm | NIST Level | Public Key | Signature |
|-----------|-----------|----------|----------------|
| `ML-DSA-65` | 3 | 1,952 bytes | 3,309 bytes |
| `ML-DSA-87` | 5 | 2,592 bytes | 4,627 bytes |

ML-DSA-44 is not supported.

---

## Step 2: Migrate and Close RS256

The default `accepted_algorithms` is `ML-DSA-87`, `ML-DSA-65` and `RS256`, so a client needs no configuration while the issuer switches over. While RS256 stays accepted, anyone able to forge an RSA signature gets in, so once the last RS256 token has expired narrow the list:

```yaml
auth_client:
  accepted_algorithms:
    - ML-DSA-87
```

---

## Deployment Notes

- An ML-DSA-87 token is about 6 KB. Check header limits in proxies (nginx allows 8 KB per header line by default).
- This covers token signatures only. Post-quantum key exchange for TLS is configured in your server or proxy, not in this library.
