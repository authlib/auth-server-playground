"""Optional error reporting to Sentry."""

import importlib.metadata
import os

try:
    import sentry_sdk
except ImportError:
    sentry_sdk = None


def setup_sentry() -> None:
    """Report the errors to Sentry when SENTRY_DSN is set."""
    if not os.environ.get("SENTRY_DSN"):
        return

    if sentry_sdk is None:
        raise RuntimeError(
            "SENTRY_DSN is set, but sentry-sdk is not installed. "
            "Install the sentry extra."
        )

    version = importlib.metadata.version("auth-server-playground")
    sentry_sdk.init(
        release=os.environ.get("SENTRY_RELEASE") or f"auth-server-playground@{version}",
        # The server handles secrets by design: client secrets, codes, tokens and keys.
        # The sentry-sdk denylist misses names such as code or code_verifier, and the
        # Referer header holds a full URL. So only a few request headers are collected.
        data_collection={
            "user_info": False,
            "cookies": {"mode": "off"},
            "http_headers": {
                "request": {
                    "mode": "allowlist",
                    "terms": ["accept", "content-type", "host", "user-agent"],
                }
            },
            "http_bodies": [],
            "url_query_params": {"mode": "off"},
            "database_query_data": False,
            "stack_frame_variables": False,
        },
        auto_session_tracking=False,
        # Without a sampler, the sentry-trace header of a request turns the traces on.
        traces_sampler=lambda context: 0,
        # The clients must not receive the tracing headers of Sentry.
        trace_propagation_targets=[],
    )
