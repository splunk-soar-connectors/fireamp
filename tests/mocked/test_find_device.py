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
"""Replay the failed find device app-test cases."""

import pytest

from tests.mocked.cases import CASES
from tests.mocked.support import FIRST_GUID, computer, envelope


@pytest.mark.parametrize(
    "name",
    ["find_device"],
)
def test_failed_app_test(name, api, replay_case):
    user = CASES[name]["parameters"][0]["user"]
    # Resolve the username through user_activity, then fetch the returned device.
    # https://pubhub.devnetcloud.com/media/secure-endpoint-api/docs/legacy-apis/v1/computer_oas.yaml
    api.expect(
        "GET",
        "/v1/computers/user_activity",
        envelope([{"connector_guid": FIRST_GUID}], total=1),
        params={"q": user},
    )
    api.expect("GET", f"/v1/computers/{FIRST_GUID}", envelope(computer(FIRST_GUID)))
    replay_case(name)
