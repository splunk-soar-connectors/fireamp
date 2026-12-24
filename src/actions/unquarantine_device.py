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
from ..client import get_client
from ..helpers import CopyForValidation, failed_action_result, isolation


# Legacy scalar action_result.data/summary paths are inapplicable: the SDK
# owns these structured result containers. Isolation has no action summary.
class UnquarantineDeviceParams(Params):
    connector_guid: str = Param(
        description="Connector GUID on endpoint",
        primary=True,
        cef_types=["fireamp connector guid"],
        column_name="Connector GUID",
    )


class UnquarantineDeviceOutputData(ActionOutput):
    available: bool | None = None
    comment: str | None = None
    isolated_by: str | None = OutputField(
        example_values=["User"], column_name="Isolated By"
    )
    status: str | None = OutputField(column_name="Device Status")
    unlock_code: str | None = None


class UnquarantineDeviceOutputMetadataLink(ActionOutput):
    self: str | None = None


class UnquarantineDeviceOutputMetadata(ActionOutput):
    links: UnquarantineDeviceOutputMetadataLink | None = None


# Cisco documents a DELETE response and says it returns the GET isolation
# result, which includes CCMS fields. Preserve those and empty acknowledgements.
class UnquarantineDeviceOutput(PermissiveActionOutput):
    version: str | None = OutputField(column_name="Version")
    data: CopyForValidation[UnquarantineDeviceOutputData | None] = None
    metadata: CopyForValidation[UnquarantineDeviceOutputMetadata | None] = None


def unquarantine_device(
    params: UnquarantineDeviceParams, soar: SOARClient, asset: Asset
) -> UnquarantineDeviceOutput:
    """Stop endpoint isolation."""
    try:
        with get_client(asset) as client:
            response = isolation(client, params.connector_guid, start=False)
    except ActionFailure as exc:
        return failed_action_result(params, str(exc), error=exc)
    soar.set_message(f"Success: stop quarantine on {params.connector_guid}")
    return UnquarantineDeviceOutput.model_validate(response)
