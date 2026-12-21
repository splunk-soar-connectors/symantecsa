# Symantec Security Analytics

Publisher: Splunk <br>
Connector Version: 4.0.0 <br>
Product Vendor: Symantec <br>
Product Name: Security Analytics <br>
Minimum Product Version: 7.0.0

This app allows querying network traffic details on Symantec Security Analytics (formerly known as BlueCoat Solera)

## Additional Security Analytics API calls

Use **make request** for appliance APIs such as capture status, interface statistics, or reporting. Supply an endpoint path beginning with `/api/`. For example, send a GET request to `/api/v6/list` to check the appliance's API response. The action uses the asset's credentials and returns the HTTP status and response text. Use **get pcap** to download a capture into the vault.

The [Broadcom API reference](https://knowledge.broadcom.com/external/article/234379/solera-connector-links.html) describes the available endpoints.

### Configuration variables

This table lists the configuration variables required to operate Symantec Security Analytics. These variables are specified when configuring a Security Analytics asset in Splunk SOAR.

VARIABLE | REQUIRED | TYPE | DESCRIPTION
-------- | -------- | ---- | -----------
**device_ip** | required | string | Device IP (e.g. 127.127.127.127) |
**verify_server_cert** | optional | boolean | Verify server certificate |
**username** | required | string | Username |
**api_key** | required | password | API key |

### Supported Actions

[test connectivity](#action-test-connectivity) - Validate the asset configuration for connectivity. <br>
[get pcap](#action-get-pcap) - Queries to return specific network traffic information <br>
[make request](#action-make-request) - Send an HTTP request to a Symantec Security Analytics API endpoint on the configured appliance.

## action: 'test connectivity'

Validate the asset configuration for connectivity.

Type: **test** <br>
Read only: **True**

Basic test for app.

#### Action Parameters

No parameters are required for this action

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'get pcap'

Queries to return specific network traffic information

Type: **investigate** <br>
Read only: **True**

This action will create a pcap file of network data and upload it to the vault. Timespan must be in specified format. Please note that the <b>name</b> of the file in the vault will be stored in such format: (filename provided in the parameter) (action run timestamp).<br>The <b>filter</b> parameter of <b>get pcap</b> accepts queries in the following format:<br><ul><li>Key-value pairs are separated by '/'<br>e.g. <b>application_group="file server"</b> can be written as <b>/application_group/file server</b></li><li>Two regular expression characters are supported : <ul><li>question mark('?')- single character</li> <li>asterisk('\*')- zero or more characters</li></ul></li><li>Logical operators like 'OR', 'AND', 'NOT' are supported</li><li>Along with '=', following operators are used '!=', '>', '>=', '\<', '\<=' in custom query as '_not_', '_gt_', '_ge_', '_lt_', '_le_' respectively</li><li>Contains('~') and not contains('!~') can also be used <br>e.g. <b>ip_protocol~t</b> which means "ip_protocol contains char 't'", can be written as <b>/ip_protocol/\*t\*</b> </li><li>Complex queries can be created using escaped curly brackets('/}') and escaped square brackets('/\]') <br>e.g. <b>(application_id=arp and (port>50000 or country!=china))</b> can be written as <b>/{/\[/application_id/arp/and/[/port/\_gt_50000/or/country/\_not_china/]/\]/}</b> </li><li>Range entries can be used to filter data <br>e.g. <b>packet_length=10-100</b> can be written as <b>/packet_length/10_to_100</b> </li><li>For more details visit <a href="https://origin-symwisedownload.symantec.com/resources/webguides/security_analytics/7.3.2/webguide/desktop/ENG/Analytics/Filtering/wildcards_and_logical_operators.htm" target="_blank">this link</a></li></ul>.

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**start_time** | required | Start of timespan (YYYY-mm-ddTHH:MM:SS) | string | |
**end_time** | required | End of timespan (YYYY-mm-ddTHH:MM:SS) | string | |
**filename** | required | Name for PCAP file to be downloaded | string | `file name` |
**filter** | required | Capture filter to apply to PCAP (Custom Query) | string | |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.start_time | string | | |
action_result.parameter.end_time | string | | |
action_result.parameter.filename | string | `file name` | |
action_result.parameter.filter | string | | |
action_result.data.\*.download_file | string | | /vault/tmp/pcap-abc123/new-pcap 2026-07-21T09:31:43 |
action_result.data.\*.filesize | numeric | | 232 |
action_result.data.\*.vault_id | string | `vault id` | |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'make request'

Send an HTTP request to a Symantec Security Analytics API endpoint on the configured appliance.

Type: **generic** <br>
Read only: **False**

'make request' action for the app. Used to handle arbitrary HTTP requests with the app's asset

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**http_method** | required | The HTTP method to use for the request. | string | |
**endpoint** | required | The endpoint to send the request to. | string | |
**headers** | optional | The headers to send with the request (JSON object). An example is {'Content-Type': 'application/json'} | string | |
**query_parameters** | optional | Parameters to append to the URL (JSON object or query string). An example is ?key=value&key2=value2 | string | |
**body** | optional | The body to send with the request (JSON object). An example is {'key': 'value', 'key2': 'value2'} | string | |
**timeout** | optional | The timeout for the request in seconds. | numeric | |
**verify_ssl** | optional | Whether to verify the SSL certificate. Default is True. | boolean | |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.http_method | string | | |
action_result.parameter.endpoint | string | | |
action_result.parameter.headers | string | | |
action_result.parameter.query_parameters | string | | |
action_result.parameter.body | string | | |
action_result.parameter.timeout | numeric | | |
action_result.parameter.verify_ssl | boolean | | |
action_result.data.\*.status_code | numeric | | 200 404 500 |
action_result.data.\*.response_body | string | | {"key": "value"} |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

______________________________________________________________________

Auto-generated Splunk SOAR Connector documentation.

Copyright 2026 Splunk Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and limitations under the License.
