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
from datetime import datetime
from os.path import basename
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx2
from pydantic import ConfigDict
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import (
    ActionOutput,
    ActionResult,
    MakeRequestOutput,
    OutputField,
)
from soar_sdk.app import App
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger
from soar_sdk.params import MakeRequestParams, Param, Params

from .client import API_PREFIX, Asset, bounded_chunks, send_api_request


app = App(
    name="Symantec Security Analytics",
    app_type="investigative",
    logo="logo_symantecsa.svg",
    logo_dark="logo_symantecsa_dark.svg",
    product_vendor="Symantec",
    product_name="Security Analytics",
    publisher="Splunk",
    appid="56ab5a6c-760a-463f-8e1d-8b29db1c1df4",
    fips_compliant=True,
    asset_cls=Asset,
)
app.app_meta_info["product_version_regex"] = "8.2.*"
logger = getLogger()

TIME_FORMAT = "%Y-%m-%dT%H:%M:%S"
MAX_PCAP_DOWNLOAD_SIZE = 100 * 1024 * 1024
PCAP_ERROR = "Result Code: {}. Error: {} Please provide valid input(s)"
EMPTY_PCAP = (
    b"\n\r\r\n4\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x02\x00\x10\x00"
    b"Solera Networks\x00\x00\x00\x00\x004\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00"
    b"\x00\x00$\x00\x00\x14\x00\x00\x00"
)


@app.test_connectivity()
def test_connectivity(asset: Asset) -> None:
    """Validate the asset configuration for connectivity."""
    logger.progress("Testing the Symantec Security Analytics API")
    try:
        with asset.connect() as client:
            response = client.get(f"{API_PREFIX}/list")
            response.raise_for_status()
            result = response.json()
    except (httpx2.HTTPError, httpx2.InvalidURL, ValueError) as exc:
        raise ActionFailure(
            f"Error connecting to Symantec Security Analytics: {exc}"
        ) from exc

    if not isinstance(result, dict) or result.get("resultCode") != "API_SUCCESS_CODE":
        raise ActionFailure(
            "Error connecting to Symantec Security Analytics. Please check your credentials and try again"
        )


class GetPcapParams(Params):
    # SOAR supplies context metadata used to associate action results with artifacts.
    model_config = ConfigDict(extra="allow")

    start_time: str = Param(description="Start of timespan (YYYY-mm-ddTHH:MM:SS)")
    end_time: str = Param(description="End of timespan (YYYY-mm-ddTHH:MM:SS)")
    filename: str = Param(
        description="Name for PCAP file to be downloaded",
        primary=True,
        cef_types=["file name"],
        column_name="File Name",
    )
    filter: str = Param(description="Capture filter to apply to PCAP (Custom Query)")


class GetPcapOutput(ActionOutput):
    download_file: str = OutputField(
        column_name="File Path",
        example_values=["/vault/tmp/pcap-abc123/new-pcap 2026-07-21T09:31:43"],
    )
    filesize: int = OutputField(column_name="File Size", example_values=[232])
    vault_id: str = OutputField(cef_types=["vault id"])


def download_pcap(
    asset: Asset, destination: Path, capture_path: str, filename: str
) -> int:
    # The Solera v6 download endpoint expects a form POST with an overridden method.
    form = {
        "path": json.dumps(capture_path),
        "name": json.dumps(filename),
        "_method": "GET",
    }
    size_error = PCAP_ERROR.format(
        "DOWNLOAD_SIZE_LIMIT_EXCEEDED", "PCAP download exceeds the 100 MiB size limit"
    )
    with (
        asset.connect() as client,
        client.stream(
            "POST", f"{API_PREFIX}/pcap/download/deepsee", data=form
        ) as response,
    ):
        if not response.is_success:
            raise ActionFailure(
                PCAP_ERROR.format(
                    f"HTTP_{response.status_code}", response.reason_phrase
                )
            )
        with destination.open("wb") as capture:
            for chunk in bounded_chunks(response, MAX_PCAP_DOWNLOAD_SIZE, size_error):
                capture.write(chunk)

    size = destination.stat().st_size
    if size == 0 or (
        size == len(EMPTY_PCAP) and destination.read_bytes() == EMPTY_PCAP
    ):
        raise ActionFailure("No packets found")
    return size


@app.action(
    name="get pcap",
    identifier="get_packet_details",
    description="Queries to return specific network traffic information",
    action_type="investigate",
    read_only=True,
    render_as="table",
    output_class=GetPcapOutput,
    verbose="This action will create a pcap file of network data and upload it to the vault. Timespan must be in specified format. Please note that the <b>name</b> of the file in the vault will be stored in such format: (filename provided in the parameter) (action run timestamp).<br>The <b>filter</b> parameter of <b>get pcap</b> accepts queries in the following format:<br><ul><li>Key-value pairs are separated by '/'<br>e.g. <b>application_group=\"file server\"</b> can be written as <b>/application_group/file server</b></li><li>Two regular expression characters are supported : <ul><li>question mark('?')- single character</li> <li>asterisk('*')- zero or more characters</li></ul></li><li>Logical operators like 'OR', 'AND', 'NOT' are supported</li><li>Along with '=', following operators are used '!=', '>', '>=', '<', '<=' in custom query as '_not_', '_gt_', '_ge_', '_lt_', '_le_' respectively</li><li>Contains('~') and not contains('!~') can also be used <br>e.g. <b>ip_protocol~t</b> which means \"ip_protocol contains char 't'\",  can be written as <b>/ip_protocol/*t*</b> </li><li>Complex queries can be created using escaped curly brackets('/}') and escaped square brackets('/]') <br>e.g. <b>(application_id=arp and (port>50000 or country!=china))</b> can be written as <b>/{/[/application_id/arp/and/[/port/_gt_50000/or/country/_not_china/]/]/}</b> </li><li>Range entries can be used to filter data <br>e.g. <b>packet_length=10-100</b> can be written as <b>/packet_length/10_to_100</b> </li><li>For more details visit <a href=\"https://origin-symwisedownload.symantec.com/resources/webguides/security_analytics/7.3.2/webguide/desktop/ENG/Analytics/Filtering/wildcards_and_logical_operators.htm\" target=\"_blank\">this link</a></li></ul>.",
)
def get_packet_details(params: GetPcapParams, soar: SOARClient, asset: Asset):
    try:
        return get_pcap(params, soar, asset)
    except ActionFailure as exc:
        # Keep the original inputs available at action_result.parameter on failure.
        return ActionResult(
            status=False, message=exc.message, param=params.model_dump()
        )


def get_pcap(params: GetPcapParams, soar: SOARClient, asset: Asset) -> GetPcapOutput:
    try:
        start = datetime.strptime(params.start_time, TIME_FORMAT)  # noqa: DTZ007
        end = datetime.strptime(params.end_time, TIME_FORMAT)  # noqa: DTZ007
    except ValueError as exc:
        raise ActionFailure(f"Please provide time in '{TIME_FORMAT}' format") from exc

    # Preserve the legacy action's local wall-clock comparison.
    now = datetime.now()  # noqa: DTZ005
    if start >= end or start > now:
        raise ActionFailure("The given time range is incorrect")
    if not params.filter.startswith("/"):
        raise ActionFailure("The given filter query is incorrect")

    filename = basename(params.filename)  # noqa: PTH119 - preserve trailing slash handling
    name = f"{filename} {now:{TIME_FORMAT}}"
    capture_filter = params.filter.replace("\\", "/")
    capture_path = f"/timespan/{params.start_time}_{params.end_time}{capture_filter}/"

    try:
        with TemporaryDirectory(
            prefix="pcap-", dir=soar.vault.get_vault_tmp_dir()
        ) as temp_dir:
            destination = Path(temp_dir) / name
            size = download_pcap(asset, destination, capture_path, name)
            try:
                vault_id = soar.vault.add_attachment(
                    soar.get_executing_container_id(), str(destination), name
                )
            except Exception as exc:
                raise ActionFailure(
                    f"Unable to add file to the vault. Error: {exc}"
                ) from exc
            if not vault_id:
                raise ActionFailure("Unable to add file to the vault.")
    except (httpx2.RequestError, httpx2.InvalidURL, OSError) as exc:
        raise ActionFailure(f"Unable to download PCAP: {exc}") from exc

    soar.set_message("PCAP file written to vault successfully")
    return GetPcapOutput(
        download_file=str(destination), filesize=size, vault_id=vault_id
    )


@app.make_request()
def make_request(params: MakeRequestParams, asset: Asset) -> MakeRequestOutput:
    """Send an HTTP request to a Symantec Security Analytics API endpoint on the configured appliance."""
    status, body = send_api_request(params, asset)
    return MakeRequestOutput(status_code=status, response_body=body)


if __name__ == "__main__":
    app.cli()
