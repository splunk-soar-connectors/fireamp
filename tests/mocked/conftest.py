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
"""Shared HTTP transport and action setup for the FireAMP mocks."""

import json
from collections import deque
from functools import partial

import httpx2 as httpx
import pytest

from src.app import create_fireamp_app
from tests.mocked.support import check_case


class MockAPI:
    def __init__(self):
        self.pending = deque()

    def expect(
        self, method, path, response=None, *, params=None, body=None, status=200
    ):
        self.pending.append((method, path, params or {}, body, status, response))

    def __call__(self, request):
        assert request.url.host == "fireamp.invalid"
        assert request.headers["authorization"].startswith("Basic ")
        assert self.pending, (
            f"Unexpected FireAMP request: {request.method} {request.url}"
        )
        method, path, params, body, status, response = self.pending.popleft()
        assert (request.method, request.url.path) == (method, path)
        assert dict(request.url.params) == params
        assert (json.loads(request.content) if request.content else None) == body
        if response is None:
            return httpx.Response(status)
        return httpx.Response(status, json=response)


@pytest.fixture
def api(monkeypatch):
    mock = MockAPI()
    client = httpx.Client
    monkeypatch.setattr(
        "src.client.httpx.Client",
        lambda **kwargs: client(transport=httpx.MockTransport(mock), **kwargs),
    )
    yield mock
    missing = [(method, path) for method, path, *_ in mock.pending]
    assert not missing, f"Missing FireAMP requests: {missing}"


@pytest.fixture(scope="module")
def action_metadata():
    actions = create_fireamp_app().actions_manager.get_actions_meta_list()
    return {action.identifier: action.model_dump() for action in actions}


@pytest.fixture
def replay_case(action_metadata):
    return partial(check_case, action_metadata=action_metadata)
