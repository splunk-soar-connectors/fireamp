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
"""Replay the failed get device info app-test cases."""

import pytest

from tests.mocked.cases import CASES
from tests.mocked.support import FIRST_GUID, computer, envelope
from tests.mocked.test_list_endpoints import expect_list_endpoints


@pytest.mark.parametrize(
    "name",
    ["get_device_info", "get_device_info_1_000", "get_device_info_valid_details_000"],
)
def test_failed_app_test(name, api, replay_case):
    case = CASES[name]
    (params,) = case["parameters"]
    connector_guid = params.get("connector_guid")
    if case.get("parameters_with_stored_results"):
        expect_list_endpoints(api)
        connector_guid = FIRST_GUID
    # Cisco v1 wraps a single computer object in data.
    # https://pubhub.devnetcloud.com/media/secure-endpoint-api/docs/legacy-apis/v1/computer_oas.yaml
    api.expect(
        "GET", f"/v1/computers/{connector_guid}", envelope(computer(connector_guid))
    )
    replay_case(name)
