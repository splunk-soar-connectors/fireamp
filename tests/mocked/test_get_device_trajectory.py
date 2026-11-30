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
"""Replay the failed get device trajectory app-test cases."""

from datetime import UTC, datetime
from urllib.parse import urlencode

import pytest

from tests.mocked.cases import CASES
from tests.mocked.support import FIRST_GUID, computer, envelope, event
from tests.mocked.test_list_endpoints import expect_list_endpoints


@pytest.mark.parametrize(
    "name",
    [
        "get_device_trajectory",
        "get_device_trajectory_all_valid_001",
        "get_device_trajectory_connector_guid_fil_001",
        "get_device_trajectory_connector_guid_day_001",
        "get_device_tra_connector_guid_limit_001",
        "get_device_trajectory_executed_False_001",
        "get_device_trajectory_larvalue_daysback_001",
        "get_device_trajectory_0_value_daysback_001",
        "get_device_trajectory_connector_guid_onl_000",
    ],
)
def test_failed_app_test(name, api, replay_case, action_metadata):
    case = CASES[name]
    (params,) = case["parameters"]
    connector_guid = params.get("connector_guid")
    if case.get("parameters_with_stored_results"):
        expect_list_endpoints(api)
        connector_guid = FIRST_GUID

    # Cisco returns computer and events together and documents q and limit.
    # Its v1 trajectory example also includes a string environment.
    # https://pubhub.devnetcloud.com/media/secure-endpoint-api/docs/legacy-apis/v1/computer_oas.yaml
    path = f"/v1/computers/{connector_guid}/trajectory"
    limit = params.get("limit") or 500
    query = {"limit": str(limit)}
    if activity_filter := params.get("filter"):
        query["q"] = activity_filter
    now = datetime.now(UTC)
    events = [event(connector_guid, age, now) for age in (1, 300, 3, 4, 5)]
    events[0]["command_line"] = {"environment": "test"}
    events[2]["command_line"] = {"environment": {"USERNAME": "test-user"}}
    for offset in range(0, len(events), limit):
        page_query = {**query, "offset": str(offset)} if offset else query
        api.expect(
            "GET",
            path,
            envelope(
                {
                    "computer": computer(connector_guid),
                    "events": events[offset : offset + limit],
                },
                total=len(events),
                self_url=f"https://fireamp.invalid{path}?{urlencode(page_query)}",
            ),
            params=page_query,
        )

    response = replay_case(name)
    data = response["data"][0]
    assert (
        data["metadata"]["links"]["self"]
        == f"https://fireamp.invalid{path}?{urlencode(query)}"
    )
    expected_ids = [1, 300, 3, 4, 5]
    if params.get("days_back") == 250:
        expected_ids.remove(300)
    assert [item["id"] for item in data["events"]] == expected_ids
    assert response["summary"]["total_trajectories"] == len(expected_ids)
    returned = {item["id"]: item for item in data["events"]}
    assert returned[1]["command_line"]["environment"] == "test"
    assert returned[3]["command_line"]["environment"]["USERNAME"] == "test-user"
    if "widget" in case:
        link_column = next(
            field
            for field in action_metadata["get_device_trajectory"]["output"]
            if field.get("column_name") == "Link"
        )
        assert link_column["data_path"] == "action_result.data.*.metadata.links.self"
