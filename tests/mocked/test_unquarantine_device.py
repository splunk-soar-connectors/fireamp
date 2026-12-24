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
"""Replay the failed unquarantine device app-test cases."""

import pytest

from tests.mocked.cases import CASES
from tests.mocked.support import SECOND_GUID
from tests.mocked.test_list_endpoints import expect_list_endpoints
from tests.mocked.test_quarantine_device import expect_quarantine


@pytest.mark.parametrize(
    "name",
    ["unquarantine_device", "unquarantine_device_connector_guid_valid_000"],
)
def test_failed_app_test(name, api, replay_case):
    case = CASES[name]
    if previous := case.get("previous_action"):
        connector_guid = CASES[previous]["parameters"][0]["connector_guid"]
        expect_quarantine(api, connector_guid)
    else:
        expect_list_endpoints(api)
        connector_guid = SECOND_GUID
    # Keep the no-content replay fixture. Cisco shows HTTP 200 with a JSON body.
    # https://pubhub.devnetcloud.com/media/secure-endpoint-api/docs/legacy-apis/v1/endpoint_isolation_oas.yaml
    api.expect("DELETE", f"/v1/computers/{connector_guid}/isolation", status=204)
    replay_case(name)
