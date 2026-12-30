from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit, urlunsplit

import boto3
from botocore.config import Config

from .config import settings

_BOTO_CONFIG = Config(
    retries={"max_attempts": 2, "mode": "standard"},
    connect_timeout=5,
    read_timeout=15,
    s3={"addressing_style": "path"},
)


_LOCAL_MOTO_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "moto"})


def _strip_s3control_account_prefix(request: Any, **kwargs: Any) -> None:
    """Undo botocore's {account_id}. host rewrite strictly for allowlisted local Moto hosts."""
    moto_parts = urlsplit(settings.moto_url)
    if moto_parts.hostname not in _LOCAL_MOTO_HOSTS:
        return
    parts = urlsplit(request.url)
    expected_netloc = f"{settings.account_id}.{moto_parts.netloc}"
    if parts.netloc == expected_netloc:
        request.url = urlunsplit((parts.scheme, moto_parts.netloc, parts.path, parts.query, parts.fragment))
        request.headers["Host"] = moto_parts.netloc
        for k in [hk for hk in list(request.headers.keys()) if hk.lower() == "x-amz-account-id"]:
            del request.headers[k]
        request.headers["x-amz-account-id"] = settings.account_id


def boto_client(service: str, region: str | None = None) -> Any:
    """Create a boto3 client aimed strictly at the internal Moto server with synthetic creds."""
    reg = region or settings.default_region
    if service in ("iam",):
        reg = "us-east-1"
    client = boto3.client(
        service,
        region_name=reg,
        endpoint_url=settings.moto_url,
        aws_access_key_id=settings.access_key,
        aws_secret_access_key=settings.secret_key,
        config=_BOTO_CONFIG,
    )
    if service == "s3control":
        client.meta.events.register("before-send.s3-control.*", _strip_s3control_account_prefix)
    return client
