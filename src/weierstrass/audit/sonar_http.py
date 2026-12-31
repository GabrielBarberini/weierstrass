"""Low-level HTTPS GET JSON helper for sonarcloud.io."""

from __future__ import annotations

import contextlib
import http.client
import json
from typing import Any

from returns import io, result

_SONAR_HOST = 'sonarcloud.io'


@io.impure_safe
def _raw_https_get(api_path: str) -> tuple[int, str]:
    with contextlib.closing(
        http.client.HTTPSConnection(_SONAR_HOST, timeout=30)
    ) as conn:
        conn.request('GET', api_path, headers={'Accept': 'application/json'})
        resp = conn.getresponse()
        return resp.status, resp.read().decode('utf-8', errors='replace')


def default_https_get(api_path: str) -> io.IOResult[dict[str, Any], str]:
    """Perform an HTTPS GET against sonarcloud.io and decode a JSON dict."""

    def _decode(pair: tuple[int, str]) -> result.Result[dict[str, Any], str]:
        status, body = pair
        if status != 200:
            return result.Failure(
                f'SonarCloud API HTTP {status} for {api_path}'
            )
        parsed = json.loads(body) if body.strip() else None
        if not isinstance(parsed, dict):
            return result.Failure(
                f'unexpected SonarCloud response shape for {api_path}'
            )
        return result.Success(parsed)

    return (
        _raw_https_get(api_path)
        .alt(lambda exc: f'SonarCloud request failed: {exc}')
        .bind_result(_decode)
    )
