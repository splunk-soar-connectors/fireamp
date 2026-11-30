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
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, OutputField, PermissiveActionOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import get_client, request_json
from ..helpers import CopyForValidation, failed_action_result, guid


class GetDeviceInfoParams(Params):
    connector_guid: str = Param(
        description="Connector GUID on endpoint",
        primary=True,
        cef_types=["fireamp connector guid"],
    )


# Contract correction: scalar IP/group/technique array paths are inapplicable;
# Secure Endpoint returns arrays, represented by standard SDK list fields.


class GetDeviceInfoOutputDataLink(ActionOutput):
    computer: str | None = OutputField(cef_types=["url"])
    group: str | None = OutputField(cef_types=["url"])
    trajectory: str | None = OutputField(cef_types=["url"])


class GetDeviceInfoOutputDataOrbital(ActionOutput):
    status: str | None = OutputField(example_values=["not_enabled"])


class GetDeviceInfoOutputDataIsolation(ActionOutput):
    status: str | None = OutputField(example_values=["not_isolated"])
    available: bool | None = OutputField(example_values=[True])


class GetDeviceInfoOutputDataNetworkAddress(ActionOutput):
    ip: str | None = OutputField(cef_types=["ip"], column_name="Ips")
    mac: str | None = OutputField(cef_types=["mac address"])


class GetDeviceInfoOutputDataPolicy(ActionOutput):
    guid: str | None = None
    name: str | None = None


class GetDeviceInfoOutputDataGroup(ActionOutput):
    guid: str | None = None
    name: str | None = None


class GetDeviceInfoOutputDataBpSignature(ActionOutput):
    version: str | None = None
    last_updated: str | None = None


class GetDeviceInfoOutputDataHostFirewall(ActionOutput):
    configuration_guid: str | None = None
    configuration_name: str | None = None
    status: str | None = None


class GetDeviceInfoOutputData(ActionOutput):
    os_version: str | None = None
    groups: list[GetDeviceInfoOutputDataGroup] | None = None
    faults: list[str] | None = None
    bp_signature: GetDeviceInfoOutputDataBpSignature | None = None
    host_firewall: GetDeviceInfoOutputDataHostFirewall | None = None
    active: bool | None = OutputField(column_name="Active")
    connector_guid: str | None = OutputField(
        cef_types=["fireamp connector guid"], column_name="Connector GUID"
    )
    connector_version: str | None = None
    external_ip: str | None = OutputField(cef_types=["ip"])
    group_guid: str | None = None
    hostname: str | None = OutputField(cef_types=["host name"], column_name="Host Name")
    internal_ips: list[str] | None = OutputField(cef_types=["ip"])
    links: GetDeviceInfoOutputDataLink | None = None
    demo: bool | None = OutputField(example_values=[True])
    orbital: GetDeviceInfoOutputDataOrbital | None = None
    isolation: GetDeviceInfoOutputDataIsolation | None = None
    last_seen: str | None = OutputField(example_values=["2021-05-20T09:55:41Z"])
    install_date: str | None = OutputField(example_values=["2021-04-20T09:55:41Z"])
    is_compromised: bool | None = OutputField(example_values=[False])
    windows_processor_id: str | None = OutputField(example_values=["198a4d60e2f7b53"])
    network_addresses: list[GetDeviceInfoOutputDataNetworkAddress] | None = None
    operating_system: str | None = OutputField(column_name="Operating System")
    policy: GetDeviceInfoOutputDataPolicy | None = None


class GetDeviceInfoOutputMetadataLink(ActionOutput):
    self: str | None = OutputField(cef_types=["url"])


class GetDeviceInfoOutputMetadata(ActionOutput):
    links: GetDeviceInfoOutputMetadataLink | None = None


# Cisco documents computer fields, but responses may include additional
# OS- or connector-specific fields. Preserve them in the raw response.
class GetDeviceInfoOutput(PermissiveActionOutput):
    data: CopyForValidation[GetDeviceInfoOutputData | None] = None
    metadata: CopyForValidation[GetDeviceInfoOutputMetadata | None] = None
    version: str | None = None


class GetDeviceInfoSummary(ActionOutput):
    total_endpoints: int


def get_device_info(
    params: GetDeviceInfoParams, soar: SOARClient[GetDeviceInfoSummary], asset: Asset
) -> GetDeviceInfoOutput:
    """Get endpoint details by connector GUID."""
    try:
        connector = guid(params.connector_guid, "connector_guid")
    except ActionFailure as exc:
        exc.set_action_name("get device info")
        return failed_action_result(params, str(exc))
    try:
        client = get_client(asset)
    except ActionFailure as exc:
        exc.set_action_name("get device info")
        return failed_action_result(params, str(exc))
    with client:
        try:
            response = request_json(client, f"/v1/computers/{connector}")
            if not isinstance(response.get("data"), dict):
                raise ActionFailure(
                    "Invalid response returned by Secure Endpoint: expected device data"
                )
        except ActionFailure as exc:
            return failed_action_result(
                params,
                str(exc),
                summary=GetDeviceInfoSummary(total_endpoints=0),
                error=exc,
            )
    soar.set_summary(GetDeviceInfoSummary(total_endpoints=1))
    return GetDeviceInfoOutput.model_validate(response)
