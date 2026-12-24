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
"""Replay the failed get device events app-test cases."""

from datetime import UTC, datetime

import pytest

from tests.mocked.support import FIRST_GUID, envelope, event
from tests.mocked.test_list_endpoints import expect_list_endpoints


@pytest.mark.parametrize(
    "name",
    ["get_device_events"],
)
def test_failed_app_test(name, api, replay_case):
    expect_list_endpoints(api)
    now = datetime.now(UTC)
    # Cisco's v1 Behavioral Protection example uses lists of ATT&CK IDs.
    # https://pubhub.devnetcloud.com/media/secure-endpoint-api/docs/legacy-apis/v1/event_oas.yaml
    events = [
        {
            **event(FIRST_GUID, 1, now),
            "tactics": ["TA0042"],
            "techniques": ["T1204.003"],
        },
        {
            **event(FIRST_GUID, 2, now),
            "tactics": [{"external_id": "TA0005"}],
            "techniques": [{"external_id": "T1027"}],
        },
    ]
    api.expect(
        "GET",
        "/v1/events",
        envelope(events, total=len(events)),
        params={"connector_guid": FIRST_GUID},
    )
    response = replay_case(name)
    documented, structured = response["data"][0]["events"]
    assert documented["tactics"] == ["TA0042"]
    assert documented["techniques"] == ["T1204.003"]
    assert structured["tactics"][0]["external_id"] == "TA0005"
    assert structured["techniques"][0]["external_id"] == "T1027"
