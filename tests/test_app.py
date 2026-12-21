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
import json
from pathlib import Path
from urllib.parse import parse_qs
from unittest.mock import Mock

import httpx2
import pytest
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams

from src.app import (
    EMPTY_PCAP,
    GetPcapParams,
    get_packet_details,
    get_pcap,
    make_request,
)
from src.client import Asset


@pytest.fixture
def asset():
    return Asset(
        device_ip="appliance",
        username="test-user",
        api_key="example-key",  # pragma: allowlist secret
        verify_server_cert=False,
    )


@pytest.fixture
def params():
    return GetPcapParams(
        start_time="2017-03-10T05:50:00",
        end_time="2021-11-10T05:50:00",
        filename="../example.pcap",
        filter="/application_id/arp",
    )


@pytest.fixture
def soar(tmp_path):
    client = Mock()
    client.vault.get_vault_tmp_dir.return_value = str(tmp_path)
    client.get_executing_container_id.return_value = 42
    return client


def mock_http(monkeypatch, handler):
    monkeypatch.setattr(
        Asset,
        "connect",
        lambda self, **kwargs: httpx2.Client(
            base_url="https://appliance", transport=httpx2.MockTransport(handler)
        ),
    )


def test_pcap_preserves_request_and_output(monkeypatch, params, asset, soar, tmp_path):
    def handle(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v6/pcap/download/deepsee"
        form = parse_qs(request.content.decode())
        assert form["_method"] == ["GET"]
        assert (
            json.loads(form["path"][0])
            == "/timespan/2017-03-10T05:50:00_2021-11-10T05:50:00/application_id/arp/"
        )
        assert json.loads(form["name"][0]).startswith("example.pcap ")
        return httpx2.Response(200, content=b"packet data")

    def attach(container_id, path, name):
        assert container_id == 42
        assert Path(path).read_bytes() == b"packet data"
        assert Path(path).name == name
        return "1111111111111111111111111111111111111111"

    mock_http(monkeypatch, handle)
    soar.vault.add_attachment.side_effect = attach
    result = get_pcap(params, soar, asset)

    assert result.filesize == 11
    assert Path(result.download_file).name.startswith("example.pcap ")
    assert result.vault_id == "1111111111111111111111111111111111111111"
    assert list(tmp_path.iterdir()) == []
    soar.set_message.assert_called_once_with("PCAP file written to vault successfully")


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx2.Response(403, content=b"invalid credentials"), "HTTP_403"),
        (httpx2.Response(200, content=b""), "No packets found"),
        (httpx2.Response(200, content=EMPTY_PCAP), "No packets found"),
        (
            httpx2.Response(200, headers={"Content-Length": "6"}, content=b"abc"),
            "100 MiB",
        ),
    ],
)
def test_pcap_rejects_invalid_download(
    monkeypatch, params, asset, soar, tmp_path, response, message
):
    mock_http(monkeypatch, lambda request: response)
    if message == "100 MiB":
        monkeypatch.setattr("src.app.MAX_PCAP_DOWNLOAD_SIZE", 5)

    with pytest.raises(ActionFailure, match=message):
        get_pcap(params, soar, asset)

    soar.vault.add_attachment.assert_not_called()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("failure", ["size", "read"])
def test_pcap_cleans_up_partial_stream(
    monkeypatch, params, asset, soar, tmp_path, failure
):
    class BrokenStream(httpx2.SyncByteStream):
        def __iter__(self):
            yield b"x" * 65536
            if failure == "size":
                yield b"y" * 2
            else:
                raise httpx2.ReadError("connection dropped")

    monkeypatch.setattr("src.app.MAX_PCAP_DOWNLOAD_SIZE", 65537)
    mock_http(monkeypatch, lambda request: httpx2.Response(200, stream=BrokenStream()))

    with pytest.raises(ActionFailure, match=r"100 MiB|connection dropped"):
        get_pcap(params, soar, asset)
    assert list(tmp_path.iterdir()) == []
    soar.vault.add_attachment.assert_not_called()


def test_make_request_returns_api_response(monkeypatch, asset):
    def handle(request):
        assert request.method == "GET"
        assert request.url.host == asset.device_ip
        assert request.url.path == "/api/v6/list"
        assert request.url.params.multi_items() == [
            ("embedded", "yes"),
            ("x", "1"),
            ("x", "2"),
        ]
        return httpx2.Response(200, json={"resultCode": "API_SUCCESS_CODE"})

    mock_http(monkeypatch, handle)
    output = make_request.__wrapped__(
        MakeRequestParams(
            http_method="GET",
            endpoint="/api/v6/list?embedded=yes",
            query_parameters="?x=1&x=2",
        ),
        asset,
    )
    assert output.status_code == 200
    assert json.loads(output.response_body)["resultCode"] == "API_SUCCESS_CODE"


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://other.example/api/v6/list",
        "//other.example/api/v6/list",
        "/api/%2e%2e/private",
    ],
)
def test_make_request_rejects_non_api_urls(asset, endpoint):
    with pytest.raises(ActionFailure, match="relative Symantec API path"):
        make_request.__wrapped__(
            MakeRequestParams(http_method="GET", endpoint=endpoint), asset
        )


def test_failed_pcap_preserves_playbook_context(params, asset, soar):
    original = params.model_dump()
    original["start_time"] = "invalid"
    original["context"] = {"artifact_id": 42, "parent_action_run": []}
    result = get_packet_details.__wrapped__(
        GetPcapParams.model_validate(original), soar, asset
    )

    assert not result.get_status()
    assert result.get_message() == "Please provide time in '%Y-%m-%dT%H:%M:%S' format"
    assert result.get_param() == original
