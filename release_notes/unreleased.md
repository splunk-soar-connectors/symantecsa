**Unreleased**

* Migrated the connector to Splunk SOAR SDK 10. The minimum SOAR version is now 7.0.0, and the package supports Python 3.13 and 3.15.
* Added **make request** for additional Symantec Security Analytics APIs. It uses the configured appliance and accepts relative paths under `/api/`. The response includes an HTTP status code and up to 1 MiB of response text.
* **Get PCAP** retains the `get_packet_details` identifier, the existing parameters, and the `download_file` and numeric `filesize` output paths. The staging path may now include a unique directory and is removed after use. Use the new `action_result.data.*.vault_id` output to retrieve the saved file. The action reports an empty appliance capture as “No packets found.”
* The SDK-generated manifest omits the unused `action_result.summary` declaration for **get pcap**, its custom table title, the previous appliance test-version metadata, and the manually curated examples for standard result and input paths. The three PCAP table columns retain their labels and order.
