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
from soar_sdk import logging
from soar_sdk.exceptions import ActionFailure

from .asset import Asset
from .client import get_client, request_json


def test_connectivity(asset: Asset) -> None:
    """Verify the configured Cisco Secure Endpoint credentials."""
    logging.progress("Testing asset connectivity")
    with get_client(asset) as client:
        response = request_json(client, "/v1/version")
        if not response or not response.get("version"):
            raise ActionFailure(
                "Invalid response from Secure Endpoint: version was not returned"
            )
    logging.progress("Test Connectivity Passed")
