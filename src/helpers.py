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
from copy import deepcopy
from typing import Annotated, Any, TypeVar
from uuid import UUID

import httpx2 as httpx
from pydantic import BeforeValidator
from soar_sdk.action_results import ActionOutput, ActionResult
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Params

from .client import APIActionFailure, paginate, request_json

_OutputValue = TypeVar("_OutputValue")
# The SDK fills missing optional fields in place. Validate a copy so the
# permissive parent can return the original Cisco data, including omitted keys.
CopyForValidation = Annotated[_OutputValue, BeforeValidator(deepcopy)]


def failed_action_result(
    params: Params,
    message: str,
    *,
    summary: ActionOutput | None = None,
    data: dict[str, Any] | None = None,
    error: ActionFailure | None = None,
) -> ActionResult:
    """Preserve legacy context on selected SDK failures.

    The SDK's ActionFailure adapter creates a fresh result without parameters,
    summary, or partial response data, so these paths return an explicit
    ActionResult to retain that context.
    """
    result = ActionResult(status=False, message=message, param=params.model_dump())
    if summary is not None:
        result.set_summary(summary.model_dump(by_alias=True))
    if data is None and error is not None:
        response = getattr(error, "response_data", None)
        data = response if isinstance(response, dict) else {"error": message}
    if data is not None:
        result.add_data(data)
    return result


def canonical_uuid4(value, parameter_name):
    """Return a canonical UUID4 string or raise a parameter-specific error."""
    try:
        parsed = UUID(str(value))
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError(f"Parameter {parameter_name} failed validation") from exc
    if parsed.version != 4 or str(parsed) != str(value).casefold():
        raise ValueError(f"Parameter {parameter_name} failed validation")
    return str(parsed)


def unique_exact_guid(items, requested_name, resource_name):
    """Resolve exactly one case-sensitive resource name to its GUID."""
    matches = [
        item.get("guid")
        for item in items
        if item.get("name") == requested_name and item.get("guid")
    ]
    if not matches:
        raise ValueError(f"Unable to find specified {resource_name}")
    if len(matches) > 1:
        raise ValueError(
            f"More than one {resource_name} exactly matched the requested name"
        )
    return matches[0]


def guid(value: str, parameter: str, *, canonical: bool = False) -> str:
    """Validate UUIDs; retain the legacy strict UUID4 checks where used."""
    try:
        if canonical:
            return canonical_uuid4(value, parameter)
        UUID(value, version=4)
    except (ValueError, TypeError, AttributeError) as exc:
        raise ActionFailure(f"Parameter {parameter} failed validation") from exc
    return value


def resolve_named_guid(client: httpx.Client, name: str, resource: str) -> str:
    query = (
        {"name": name}
        if resource == "group"
        else {"name[]": name, "product[]": "windows"}
    )
    endpoint = "/v1/groups" if resource == "group" else "/v1/policies"
    response = paginate(client, endpoint, params=query)
    try:
        return unique_exact_guid(response.get("data", []), name, resource)
    except ValueError as exc:
        raise ActionFailure(str(exc)) from exc


def choose_guid(
    client: httpx.Client,
    value: str | None,
    name: str | None,
    resource: str,
    *,
    strict: bool = False,
) -> str:
    if value and name:
        raise ActionFailure(
            f"Provide either a {resource} name or {resource} guid, not both"
        )
    if not (value or name):
        raise ActionFailure(f"Provide either a {resource} name or {resource} guid")
    if name:
        return resolve_named_guid(client, name, resource)
    if value is None:
        raise ActionFailure(f"Missing {resource} guid")
    return guid(value, f"{resource}_guid", canonical=strict)


def file_list_guid(
    client: httpx.Client, value: str | None, name: str | None, list_type: str | None
) -> str:
    if value:
        return guid(value, "file_list_guid")
    if not name or not list_type:
        raise ActionFailure(
            "Either type and name, or GUID are required for retrieving a file list"
        )
    if list_type not in {"application_blocking", "simple_custom_detections"}:
        raise ActionFailure("Invalid file list type")
    response = paginate(client, f"/v1/file_lists/{list_type}")
    matches = [
        item["guid"]
        for item in response["data"]
        if item.get("name", "").lower() == name.lower()
    ]
    if not matches:
        raise ActionFailure(f"File list ({name}) not found")
    unique_matches = list(dict.fromkeys(matches))
    if len(unique_matches) > 1:
        raise ActionFailure(
            f"Multiple file lists matched name ({name}) for type ({list_type}); "
            "provide the file_list_guid instead"
        )
    return str(unique_matches[0])


def hunt(
    client: httpx.Client, query: str, *, check_execution: bool = False
) -> dict[str, Any]:
    response = paginate(client, "/v1/computers/activity", params={"q": query})
    if check_execution:
        for computer in response["data"]:
            details = {
                "executed": False,
                "file_name": "",
                "file_path": "",
                "message": "File not executed",
            }
            computer["file_execution_details"] = details
            connector = computer.get("connector_guid")
            if not connector:
                details["message"] = (
                    "Unable to retrieve execution details. Details - "
                    "activity response is missing connector_guid"
                )
                continue
            try:
                trajectory = paginate(
                    client,
                    f"/v1/computers/{connector}/trajectory",
                    params={"q": query},
                    nested_key="events",
                )
            except ActionFailure as exc:
                details["message"] = (
                    f"Unable to retrieve execution details. Details - {exc}"
                )
                continue
            for event in trajectory.get("data", {}).get("events", []):
                if event.get("event_type") != "Executed by":
                    continue
                file = event.get("file")
                if not isinstance(file, dict):
                    details["message"] = (
                        "Unable to determine execution details. Details - "
                        "trajectory event is missing file data"
                    )
                    continue
                identity = file.get("identity")
                if not isinstance(identity, dict):
                    details["message"] = (
                        "Unable to determine execution details. Details - "
                        "trajectory event is missing file identity"
                    )
                    continue
                if identity.get("sha256") == query:
                    details.update(
                        executed=True,
                        file_name=file.get("file_name", ""),
                        file_path=file.get("file_path", ""),
                        message="File executed",
                    )
    return response


def isolation(
    client: httpx.Client, connector_guid: str, *, start: bool
) -> dict[str, Any]:
    connector_guid = guid(connector_guid, "connector_guid")
    method = "PUT" if start else "DELETE"
    try:
        return (
            request_json(
                client, f"/v1/computers/{connector_guid}/isolation", method=method
            )
            or {}
        )
    except ActionFailure as exc:
        action = "start" if start else "stop"
        failure = APIActionFailure(
            f"Failed to {action} quarantine on {connector_guid}. Details: {exc}",
            response_data=getattr(exc, "response_data", None),
        )
        raise failure from exc
