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
import itertools
from collections.abc import Iterator

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import (
    ActionOutput,
    OutputField,
    OutputFieldSpecification,
    PermissiveActionOutput,
)
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import get_client
from ..helpers import CopyForValidation, failed_action_result, isolation

# Contract correction: The legacy string data.available declaration is inapplicable: the API returns a boolean, as it does for unquarantine device.


# Legacy scalar action_result.data/summary paths are inapplicable: the SDK
# owns these structured result containers. Isolation has no action summary.
class QuarantineDeviceParams(Params):
    connector_guid: str = Param(
        description="Connector GUID on endpoint",
        primary=True,
        cef_types=["fireamp connector guid"],
        column_name="Connector GUID",
    )


class QuarantineDeviceOutputData(ActionOutput):
    available: bool | None = None
    comment: str | None = None
    isolated_by: str | None = OutputField(
        example_values=["User"], column_name="Isolated By"
    )
    status: str | None = OutputField(column_name="Status")
    unlock_code: str | None = None


class QuarantineDeviceOutputMetadataLink(ActionOutput):
    self: str | None = None


class QuarantineDeviceOutputMetadata(ActionOutput):
    links: QuarantineDeviceOutputMetadataLink | None = None


# Cisco documents a PUT response and says it returns the GET isolation result,
# which includes CCMS fields. Preserve those and empty acknowledgements.
class QuarantineDeviceOutput(PermissiveActionOutput):
    data: CopyForValidation[QuarantineDeviceOutputData | None] = None
    version: str | None = OutputField(column_name="Version")
    metadata: CopyForValidation[QuarantineDeviceOutputMetadata | None] = None

    @classmethod
    def _to_json_schema(
        cls,
        parent_datapath: str = "action_result.data.*",
        column_order_counter: itertools.count | None = None,
    ) -> Iterator[OutputFieldSpecification]:
        # SDK schema traversal emits nested data columns together. Swap only these
        # generated orders to retain the legacy interleaving of Version and Status.
        output_fields = list(
            super()._to_json_schema(parent_datapath, column_order_counter)
        )
        columns = {field.get("column_name"): field for field in output_fields}
        status = columns.get("Status")
        version = columns.get("Version")
        if status is not None and version is not None:
            status_order = status["column_order"]
            status["column_order"] = version["column_order"]
            version["column_order"] = status_order
        yield from output_fields


def quarantine_device(
    params: QuarantineDeviceParams, soar: SOARClient, asset: Asset
) -> QuarantineDeviceOutput:
    """Start endpoint isolation."""
    try:
        with get_client(asset) as client:
            response = isolation(client, params.connector_guid, start=True)
    except ActionFailure as exc:
        return failed_action_result(params, str(exc), error=exc)
    soar.set_message(f"Success: start quarantine on {params.connector_guid}")
    return QuarantineDeviceOutput.model_validate(response)
