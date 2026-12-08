import pico_client_auth


def test_public_api_is_pinned():
    assert sorted(pico_client_auth.__all__) == [
        "AgentClaims",
        "AgentContext",
        "AuthClientError",
        "AuthClientSettings",
        "AuthConfigurationError",
        "InsufficientPermissionsError",
        "JWKSClient",
        "MissingTokenError",
        "RoleResolver",
        "SecurityContext",
        "SigningKey",
        "TokenClaims",
        "TokenExpiredError",
        "TokenInvalidError",
        "allow_anonymous",
        "any_scope_matches",
        "load_keys",
        "requires_group",
        "requires_role",
        "requires_scope",
        "scope_matches",
    ]
