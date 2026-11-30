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
from soar_sdk.action_results import ActionOutput, ActionResult, OutputField
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import get_client, request_json
from ..helpers import failed_action_result, guid


class DisallowHashParams(Params):
    file_list_guid: str = Param(
        description="File List GUID on FireAMP",
        primary=True,
        cef_types=["fireamp file list guid"],
    )
    hash: str = Param(
        description="SHA256 of file to remove from file list",
        primary=True,
        cef_types=["hash", "sha256"],
        column_name="Hash",
    )


class DisallowHashOutputData(ActionOutput):
    description: str | None = None
    sha256: str | None = OutputField(cef_types=["hash", "sha256"])


class DisallowHashOutputMetadataLink(ActionOutput):
    next: str | None = OutputField(cef_types=["url"])
    self: str | None = OutputField(
        cef_types=["url"],
        example_values=[
            "https://api.amp.sourcefire.com/v1/file_lists/81486554-e6ef-4a57-90ee-bc564a98a94e/files/27b10529a38e0fd3128a84a543de108dc83c2b0e786ea81df8a8dc4a9e47a2e4"
        ],
    )


class DisallowHashOutputMetadataResult(ActionOutput):
    current_item_count: int | None = None
    index: int | None = None
    items_per_page: int | None = None
    total: int | None = None


class DisallowHashOutputMetadata(ActionOutput):
    links: DisallowHashOutputMetadataLink | None = None
    results: DisallowHashOutputMetadataResult | None = None


class DisallowHashOutput(ActionOutput):
    data: DisallowHashOutputData | None = None
    metadata: DisallowHashOutputMetadata | None = None
    version: str | None = OutputField(example_values=["v1.2.0"])


class DisallowHashSummary(ActionOutput):
    file_removed_from_list: bool = OutputField(column_name="File Hash Removed")


def disallow_hash(
    params: DisallowHashParams, soar: SOARClient[DisallowHashSummary], asset: Asset
) -> list[DisallowHashOutput]:
    """Remove a hash from the specified file list."""
    try:
        file_list = guid(params.file_list_guid, "file_list_guid")
    except ActionFailure as exc:
        exc.set_action_name("disallow hash")
        return failed_action_result(params, str(exc))
    soar.set_summary(DisallowHashSummary(file_removed_from_list=False))
    try:
        with get_client(asset) as client:
            response = request_json(
                client,
                f"/v1/file_lists/{file_list}/files/{params.hash}",
                method="DELETE",
                allow_duplicate=False,
                check_errors=True,
            )
    except ActionFailure as exc:
        return failed_action_result(
            params,
            str(exc),
            summary=DisallowHashSummary(file_removed_from_list=False),
            error=exc,
        )
    summary = DisallowHashSummary(file_removed_from_list=True)
    message = "Hash removed from list"
    if not response:
        # A 204 has no fields to validate. Retain the legacy empty result row.
        result = ActionResult(True, message, params.model_dump())
        result.add_data({})
        result.set_summary(summary.model_dump())
        return result
    soar.set_summary(summary)
    soar.set_message(message)
    return [DisallowHashOutput.model_validate(response)]
