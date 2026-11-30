# Copyright (c) 2026 Splunk Inc.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
# http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Shared response builders and assertions for replaying FireAMP app-tests."""

import operator
from datetime import timedelta
from types import SimpleNamespace

from src.app import create_fireamp_app
from src.asset import Asset
from tests.mocked.cases import CASES

FIRST_GUID = "11111111-1111-4111-8111-111111111111"
SECOND_GUID = "22222222-2222-4222-8222-222222222222"
STORED_RESULT_PRODUCERS = {
    key: name for name, case in CASES.items() for key in case.get("store_results", {})
}


def computer(guid):
    return {
        "connector_guid": guid,
        "hostname": "fireamp-mock",
        "active": True,
        "external_ip": "192.0.2.10",
        "network_addresses": [{"ip": "192.0.2.11"}],
        "operating_system": "Windows",
        "links": {"computer": f"https://fireamp.invalid/v1/computers/{guid}"},
    }


def envelope(data, total=None, *, self_url=None):
    response = {"version": "v1.2.0", "data": data}
    if total is not None:
        response["metadata"] = {"results": {"total": total}}
    if self_url is not None:
        response.setdefault("metadata", {})["links"] = {"self": self_url}
    return response


def event(guid, age, now):
    return {
        "id": age,
        "date": (now - timedelta(days=age)).isoformat(),
        "severity": "Medium",
        "event_type": "Threat Detected",
        "detection": "Mock Detection",
        "detection_id": "mock-detection-id",
        "connector_guid": guid,
        "computer": computer(guid),
    }


def dot_value(value, path):
    for key in path.split("."):
        value = value[int(key)] if isinstance(value, list) else value[key]
    return value


def run_case(name, stored, completed):
    if name in completed:
        return completed[name]
    case = CASES[name]
    previous = case.get("previous_action")
    if previous:
        run_case(previous, stored, completed)
    (parameters,) = case["parameters"]
    parameters = parameters.copy()
    for references in case.get("parameters_with_stored_results", []):
        for field, key in references.items():
            if key not in stored:
                run_case(STORED_RESULT_PRODUCERS[key], stored, completed)
            parameters[field] = stored[key]

    app = create_fireamp_app()
    identifier = case["action_name"].replace(" ", "_")
    action = app.get_actions()[identifier]
    # SOAR drops blank optional fields at action input. Preserve nonempty
    # original arguments (including "True") and let the SDK validate them.
    params = action.params_class(**{k: v for k, v in parameters.items() if v != ""})
    asset = Asset(
        base_url="https://fireamp.invalid",
        api_client_id="mock",
        api_key="mock",  # pragma: allowlist secret
    )
    state = {"summary": None, "message": ""}
    soar = SimpleNamespace(
        set_summary=lambda summary: state.update(summary=summary),
        get_summary=lambda: state["summary"],
        set_message=lambda message: state.update(message=message),
        get_message=lambda: state["message"],
    )
    status = action(params, soar=soar, asset=asset)
    result = app.actions_manager.get_results()[-1]
    assert status == result.get_status()
    summary = result.get_summary()
    # SOAR derives default action messages from summary fields. The SDK's
    # offline ActionResult shim only returns the explicitly supplied text.
    message = result.get_message() or ", ".join(
        f"{key.replace('_', ' ').capitalize()}: {value}"
        for key, value in summary.items()
    )
    response = {
        "status": "success" if status else "failed",
        "data": result.get_data(),
        "parameter": result.get_param(),
        "summary": summary,
        "message": message,
    }
    for key, path in case.get("store_results", {}).items():
        stored[key] = dot_value(response, path)
        assert stored[key], f"{name} did not return saved value {key}"

    completed[name] = response
    return response


def compare(actual, expected):
    if isinstance(expected, dict):
        comparison = expected.get("comparison_function", "eq")
        functions = {
            "eq": operator.eq,
            "ge": operator.ge,
            "contains": operator.contains,
            "in": lambda a, b: a in b,
            "not_in": lambda a, b: a not in b,
            "expected_in": lambda a, b: b in a,
        }
        return functions[comparison](actual, expected["value"])
    return actual == expected


def expand_path(value, parts, indices=()):
    if not parts:
        return [(indices, value)]
    key, *rest = parts
    if key == "*":
        return [
            cell
            for index, item in enumerate(value if isinstance(value, list) else [])
            for cell in expand_path(item, rest, (*indices, index))
        ]
    return expand_path(
        value.get(key) if isinstance(value, dict) else None, rest, indices
    )


def check_widget(widget, metadata, response):
    columns = sorted(
        (field for field in metadata["output"] if "column_order" in field),
        key=lambda field: field["column_order"],
    )
    headers = [field["column_name"].upper() for field in columns]
    assert headers == widget["columns"], (
        f"Generated widget columns for {metadata['identifier']}: expected {widget['columns']}, got {headers}"
    )
    paths = {
        field["column_name"].upper(): field["data_path"].split(".")[1:]
        for field in columns
    }
    for row in widget.get("rows", []):
        # Join cell matches on their array row indices so one device/event
        # must satisfy the entire expected row.
        matching_rows = {()}
        for column, expected in row.items():
            cells = expand_path(response, paths[column])
            matching_rows = {
                max((current, index), key=len)
                for current in matching_rows
                for index, value in cells
                if (current[: len(index)] == index or index[: len(current)] == current)
                and compare(str(value), expected)
            }
        assert matching_rows, f"{metadata['identifier']}: no widget row matches {row!r}"


def check_case(name, action_metadata):
    case = CASES[name]
    response = run_case(name, {}, {})
    assert response["status"] == "success", response["message"]
    for path, expected in case["result_dict"].items():
        actual = dot_value(response, path)
        assert compare(actual, expected), (
            f"{path}: got {actual!r}, expected {expected!r}"
        )
    if "widget" in case:
        identifier = case["action_name"].replace(" ", "_")
        metadata = action_metadata[identifier]
        check_widget(case["widget"], metadata, response)
    return response
