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
"""Replay the failed list endpoints app-test cases."""

import pytest

from tests.mocked.support import FIRST_GUID, SECOND_GUID, computer, envelope


def expect_list_endpoints(api):
    # Cisco v1 returns computer records in the data array.
    # https://pubhub.devnetcloud.com/media/secure-endpoint-api/docs/legacy-apis/v1/computer_oas.yaml
    devices = [computer(FIRST_GUID), computer(SECOND_GUID)]
    api.expect("GET", "/v1/computers", envelope(devices, total=len(devices)))


@pytest.mark.parametrize(
    "name",
    ["list_endpoints", "list_endpoints_1_000"],
)
def test_failed_app_test(name, api, replay_case):
    expect_list_endpoints(api)
    replay_case(name)
