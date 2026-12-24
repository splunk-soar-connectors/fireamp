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
"""Replay the failed quarantine device app-test cases."""

import pytest

from tests.mocked.cases import CASES
from tests.mocked.support import SECOND_GUID, envelope
from tests.mocked.test_list_endpoints import expect_list_endpoints


def expect_quarantine(api, connector_guid):
    # Cisco documents a successful PUT returning the pending_start state.
    # https://pubhub.devnetcloud.com/media/secure-endpoint-api/docs/legacy-apis/v1/endpoint_isolation_oas.yaml
    api.expect(
        "PUT",
        f"/v1/computers/{connector_guid}/isolation",
        envelope({"status": "pending_start", "available": True, "isolated_by": "api"}),
    )


@pytest.mark.parametrize(
    "name",
    ["quarantine_device", "quarantine_device_connector_guid_valid_000"],
)
def test_failed_app_test(name, api, replay_case):
    case = CASES[name]
    if case.get("parameters_with_stored_results"):
        expect_list_endpoints(api)
        connector_guid = SECOND_GUID
    else:
        connector_guid = case["parameters"][0]["connector_guid"]
    expect_quarantine(api, connector_guid)
    replay_case(name)
