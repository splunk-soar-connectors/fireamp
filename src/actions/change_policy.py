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
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import get_client, request_json
from ..helpers import choose_guid, failed_action_result, guid


class ChangePolicyParams(Params):
    policy_guid: str | None = Param(description="Windows policy GUID", default=None)
    policy_name: str | None = Param(description="Windows policy name", default=None)
    group_guid: str | None = Param(description="Group GUID", default=None)
    group_name: str | None = Param(description="Group name", default=None)


class ChangePolicyOutput(ActionOutput):
    policy_guid: str | None = OutputField(column_name="Group Policy GUID")
    policy_changed: bool | None = OutputField(column_name="Group Policy Changed")


class ChangePolicySummary(ActionOutput):
    policy_changed: bool
    policy_guid: str


def change_policy(
    params: ChangePolicyParams, soar: SOARClient[ChangePolicySummary], asset: Asset
) -> ChangePolicyOutput:
    """Change the Windows policy for a group."""
    try:
        if bool(params.group_guid) == bool(params.group_name):
            if params.group_guid and params.group_name:
                raise ActionFailure(
                    "Provide either a group name or group guid, not both"
                )
            raise ActionFailure("Provide either a group name or group guid")
        if bool(params.policy_guid) == bool(params.policy_name):
            if params.policy_guid and params.policy_name:
                raise ActionFailure(
                    "Provide either a policy name or policy guid, not both"
                )
            raise ActionFailure("Provide either a policy name or policy guid")
        if params.group_guid:
            guid(params.group_guid, "group_guid", canonical=True)
        if params.policy_guid:
            guid(params.policy_guid, "policy_guid", canonical=True)
        with get_client(asset) as client:
            group = choose_guid(
                client, params.group_guid, params.group_name, "group", strict=True
            )
            policy = choose_guid(
                client, params.policy_guid, params.policy_name, "policy", strict=True
            )
            request_json(
                client,
                f"/v1/groups/{group}",
                method="PATCH",
                json={"windows_policy_guid": policy},
            )
        soar.set_summary(ChangePolicySummary(policy_changed=True, policy_guid=policy))
        soar.set_message("Successfully changed windows policy")
        return ChangePolicyOutput(policy_changed=True, policy_guid=policy)
    except ActionFailure as exc:
        exc.set_action_name("change policy")
        return failed_action_result(params, str(exc))
