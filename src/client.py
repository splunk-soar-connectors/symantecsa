# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import json
from collections.abc import Iterator
from urllib.parse import parse_qsl, unquote, urlsplit

import httpx2
from soar_sdk.asset import AssetField, BaseAsset
from soar_sdk.auth import BasicAuth
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams


API_PREFIX = "/api/v6"
REQUEST_TIMEOUT = 60
MAX_API_RESPONSE_SIZE = 1024 * 1024


class Asset(BaseAsset):
    device_ip: str = AssetField(description="Device IP (e.g. 127.127.127.127)")
    verify_server_cert: bool = AssetField(
        description="Verify server certificate", required=False, default=True
    )
    username: str = AssetField(description="Username")
    api_key: str = AssetField(description="API key", sensitive=True)

    def connect(
        self, *, timeout: int = REQUEST_TIMEOUT, require_verification: bool = False
    ) -> httpx2.Client:
        return httpx2.Client(
            base_url=f"https://{self.device_ip}",
            auth=BasicAuth(self.username, self.api_key),
            verify=self.verify_server_cert or require_verification,
            timeout=timeout,
            follow_redirects=False,
        )


def bounded_chunks(
    response: httpx2.Response, limit: int, error_message: str
) -> Iterator[bytes]:
    try:
        content_length = int(response.headers.get("Content-Length", "0"))
    except ValueError:
        content_length = 0
    if content_length > limit:
        raise ActionFailure(error_message)

    received = 0
    for chunk in response.iter_bytes(chunk_size=65536):
        received += len(chunk)
        if received > limit:
            raise ActionFailure(error_message)
        yield chunk


def request_endpoint(endpoint: str) -> httpx2.URL:
    try:
        parts = urlsplit(endpoint)
        path = unquote(parts.path)
        if (
            not endpoint.startswith("/api/")
            or parts.scheme
            or parts.netloc
            or parts.fragment
            or "\\" in path
            or "%" in path
            or any(segment in {".", ".."} for segment in path.split("/"))
        ):
            raise ValueError
        return httpx2.URL(endpoint)
    except (ValueError, httpx2.InvalidURL) as exc:
        raise ActionFailure(
            "Enter a relative Symantec API path starting with /api/."
        ) from exc


def request_headers(raw_headers: str | None) -> httpx2.Headers:
    try:
        values = json.loads(raw_headers) if raw_headers else {}
        if not isinstance(values, dict) or not all(
            isinstance(value, str) for value in values.values()
        ):
            raise ValueError
        headers = httpx2.Headers(values)
    except (TypeError, ValueError) as exc:
        raise ActionFailure(
            "Headers must be a JSON object containing string values."
        ) from exc

    if {
        "authorization",
        "proxy-authorization",
        "host",
        "content-length",
        "transfer-encoding",
    } & headers.keys():
        raise ActionFailure(
            "Request headers cannot override the asset's authentication, host, or request framing."
        )
    return headers


def request_query(endpoint: httpx2.URL, raw_query: str | None) -> httpx2.URL:
    if not raw_query:
        return endpoint

    try:
        if raw_query.lstrip().startswith(("{", "[")):
            query = json.loads(raw_query)
            if not isinstance(query, dict):
                raise ValueError
        else:
            query = parse_qsl(
                raw_query.removeprefix("?"), keep_blank_values=True, strict_parsing=True
            )
        return endpoint.copy_merge_params(query)
    except (TypeError, ValueError) as exc:
        raise ActionFailure(
            "Query parameters must be a JSON object or a URL query string."
        ) from exc


def send_api_request(params: MakeRequestParams, asset: Asset) -> tuple[int, str]:
    endpoint = request_query(request_endpoint(params.endpoint), params.query_parameters)
    headers = request_headers(params.headers)
    timeout = params.timeout if params.timeout is not None else REQUEST_TIMEOUT
    if timeout <= 0:
        raise ActionFailure("Timeout must be greater than zero.")

    if params.body and "content-type" not in headers:
        headers["Content-Type"] = "application/json"
    require_verification = "verify_ssl" in params.model_fields_set and params.verify_ssl

    try:
        with (
            asset.connect(
                timeout=timeout, require_verification=require_verification
            ) as client,
            client.stream(
                params.http_method, endpoint, headers=headers, content=params.body
            ) as response,
        ):
            content = b"".join(
                bounded_chunks(
                    response, MAX_API_RESPONSE_SIZE, "API response exceeds 1 MiB."
                )
            )
            return response.status_code, content.decode(
                response.encoding or "utf-8", errors="replace"
            )
    except (httpx2.RequestError, httpx2.InvalidURL) as exc:
        raise ActionFailure(
            f"Unable to contact Symantec Security Analytics: {exc}"
        ) from exc
