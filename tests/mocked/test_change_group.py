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
"""Replay the failed change group app-test cases."""

import pytest

from tests.mocked.cases import CASES
from tests.mocked.support import FIRST_GUID, computer, envelope
from tests.mocked.test_list_endpoints import expect_list_endpoints


@pytest.mark.parametrize(
    "name",
    [
        "change_group",
        "change_group_without_group_name_002",
        "change_group_without_group_guid_000",
    ],
)
def test_failed_app_test(name, api, replay_case):
    case = CASES[name]
    (params,) = case["parameters"]
    connector_guid = params.get("connector_guid")
    if case.get("parameters_with_stored_results"):
        expect_list_endpoints(api)
        connector_guid = FIRST_GUID
    group_guid = params.get("group_guid")
    if group_name := params.get("group_name"):
        group_guid = "2114e1cd-d36d-4c56-aefe-ea2a70cc1715"
        # The group lookup uses Cisco's documented name query parameter.
        # https://pubhub.devnetcloud.com/media/secure-endpoint-api/docs/legacy-apis/v1/group_oas.yaml
        api.expect(
            "GET",
            "/v1/groups",
            envelope([{"guid": group_guid, "name": group_name}], total=1),
            params={"name": group_name},
        )
    # Replay the legacy JSON body and HTTP 200 fixture. Cisco's reference
    # documents a group_guid query parameter and HTTP 202 for this PATCH.
    # https://pubhub.devnetcloud.com/media/secure-endpoint-api/docs/legacy-apis/v1/computer_oas.yaml
    body = {"group_guid": group_guid}
    api.expect(
        "PATCH",
        f"/v1/computers/{connector_guid}",
        envelope({**computer(connector_guid), **body}),
        body=body,
    )
    replay_case(name)
