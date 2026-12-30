"""Reusable OAuth 2.0 and OpenID Connect provider adapters and registry."""

from app.oauth.base import (
    OAuthIdentity,
    OAuthProvider,
    OAuthTokenResult,
    OIDCProviderBase,
    compute_code_challenge,
    generate_code_verifier,
)
from app.oauth.registry import OAuthProviderRegistry, build_default_registry

__all__ = [
    "OAuthIdentity",
    "OAuthProvider",
    "OAuthProviderRegistry",
    "OAuthTokenResult",
    "OIDCProviderBase",
    "build_default_registry",
    "compute_code_challenge",
    "generate_code_verifier",
]
