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
"""Snapshot of the 23 failed app-test cases and their original assertions.

Source: app-tests FireAMP branch; see function_name for each case.
"""

CASES = {
    "list_endpoints": {
        "action_name": "list endpoints",
        "function_name": "list_endpoints",
        "wait_after_action_run": 5,
        "result_dict": {
            "summary.total_endpoints": {"value": 0, "comparison_function": "ge"},
            "message": {
                "value": "Total endpoints",
                "comparison_function": "expected_in",
            },
        },
        "parameters": [{}],
        "widget": {
            "columns": [
                "ACTIVE",
                "CONNECTOR GUID",
                "EXTERNAL IP",
                "HOST NAME",
                "IP",
                "OPERATING SYSTEM",
            ],
            "rows": [
                {
                    "ACTIVE": {"value": ["True", "False"], "comparison_function": "in"},
                    "OPERATING SYSTEM": {
                        "value": ["", None, "None"],
                        "comparison_function": "not_in",
                    },
                }
            ],
        },
        "store_results": {
            "connector_guid": "data.0.data.0.connector_guid",
            "device_connector_guid": "data.0.data.1.connector_guid",
        },
        "tags": ["sanity"],
    },
    "find_device": {
        "action_name": "find device",
        "function_name": "find_device",
        "wait_after_action_run": 5,
        "result_dict": {
            "message": {"value": "Total endpoints: ", "comparison_function": "contains"}
        },
        "parameters": [{"user": "johndoe"}],
        "widget": {
            "columns": [
                "ACTIVE",
                "CONNECTOR GUID",
                "HOST NAME",
                "IPS",
                "OPERATING SYSTEM",
            ],
            "rows": [
                {
                    "OPERATING SYSTEM": {
                        "value": ["", None, "None"],
                        "comparison_function": "not_in",
                    }
                }
            ],
        },
        "tags": ["sanity"],
    },
    "quarantine_device": {
        "action_name": "quarantine device",
        "function_name": "quarantine_device",
        "run_mode": "backend",
        "wait_after_action_run": 30,
        "result_dict": {
            "message": {"value": "Success: ", "comparison_function": "contains"}
        },
        "parameters": [{}],
        "parameters_with_stored_results": [{"connector_guid": "device_connector_guid"}],
        "widget": {
            "columns": ["CONNECTOR GUID", "ISOLATED BY", "VERSION", "STATUS"],
            "rows": [
                {
                    "CONNECTOR GUID": {
                        "value": ["", None, "None"],
                        "comparison_function": "not_in",
                    }
                }
            ],
        },
        "tags": ["sanity"],
    },
    "unquarantine_device": {
        "action_name": "unquarantine device",
        "function_name": "unquarantine_device",
        "wait_after_action_run": 5,
        "run_mode": "backend",
        "result_dict": {
            "message": {"value": "Success: ", "comparison_function": "contains"}
        },
        "parameters": [{}],
        "parameters_with_stored_results": [{"connector_guid": "device_connector_guid"}],
        "widget": {
            "columns": ["CONNECTOR GUID", "VERSION", "ISOLATED BY", "DEVICE STATUS"],
            "rows": [
                {
                    "CONNECTOR GUID": {
                        "value": ["", None, "None"],
                        "comparison_function": "not_in",
                    }
                }
            ],
        },
        "tags": ["sanity"],
    },
    "change_group": {
        "action_name": "change group",
        "function_name": "change_group",
        "wait_after_action_run": 5,
        "run_mode": "backend",
        "result_dict": {
            "message": {
                "value": "Successfully changed group",
                "comparison_function": "eq",
            }
        },
        "parameters_with_stored_results": [{"connector_guid": "connector_guid"}],
        "parameters": [{"group_guid": "2114e1cd-d36d-4c56-aefe-ea2a70cc1715"}],
        "widget": {
            "columns": ["GROUP CHANGED", "GROUP GUID"],
            "rows": [{"GROUP CHANGED": "True"}],
        },
        "tags": ["sanity"],
    },
    "get_device_events": {
        "action_name": "get device events",
        "function_name": "get_device_events",
        "wait_after_action_run": 5,
        "run_mode": "backend",
        "result_dict": {
            "message": {"value": "Total events: ", "comparison_function": "contains"}
        },
        "parameters": [{}],
        "parameters_with_stored_results": [{"connector_guid": "connector_guid"}],
        "widget": {
            "columns": [
                "EVENT TYPE",
                "HOSTNAME",
                "ID",
                "CONNECTOR GUID",
                "DETECTION",
                "DETECTION ID",
            ],
            "rows": [
                {
                    "CONNECTOR GUID": {
                        "value": ["", None, "None"],
                        "comparison_function": "not_in",
                    }
                }
            ],
        },
        "tags": ["sanity"],
    },
    "get_device_trajectory": {
        "action_name": "get device trajectory",
        "function_name": "get_device_trajectory",
        "wait_after_action_run": 5,
        "run_mode": "backend",
        "result_dict": {
            "message": {
                "value": "Total trajectories: ",
                "comparison_function": "contains",
            }
        },
        "parameters": [{}],
        "parameters_with_stored_results": [{"connector_guid": "connector_guid"}],
        "widget": {
            "columns": ["ID", "SEVERITY", "DETECTION ID", "EVENT TYPE", "DATE", "LINK"],
            "rows": [
                {
                    "SEVERITY": "Medium",
                    "ID": {
                        "value": ["", None, "None"],
                        "comparison_function": "not_in",
                    },
                    "DETECTION ID": {
                        "value": ["", None, "None"],
                        "comparison_function": "not_in",
                    },
                    "EVENT TYPE": {
                        "value": ["", None, "None"],
                        "comparison_function": "not_in",
                    },
                    "DATE": {
                        "value": ["", None, "None"],
                        "comparison_function": "not_in",
                    },
                }
            ],
        },
        "tags": ["sanity"],
    },
    "get_device_info": {
        "action_name": "get device info",
        "function_name": "get_device_info",
        "wait_after_action_run": 5,
        "run_mode": "backend",
        "result_dict": {
            "summary.total_endpoints": {"value": 0, "comparison_function": "ge"},
            "message": {
                "value": "Total endpoints",
                "comparison_function": "expected_in",
            },
        },
        "parameters": [{}],
        "parameters_with_stored_results": [{"connector_guid": "connector_guid"}],
        "widget": {
            "columns": [
                "ACTIVE",
                "CONNECTOR GUID",
                "HOST NAME",
                "IPS",
                "OPERATING SYSTEM",
            ],
            "rows": [
                {
                    "CONNECTOR GUID": {
                        "value": ["", None, "None"],
                        "comparison_function": "not_in",
                    },
                    "ACTIVE": {"value": ["True", "False"], "comparison_function": "in"},
                    "OPERATING SYSTEM": {
                        "value": ["", None, "None"],
                        "comparison_function": "not_in",
                    },
                }
            ],
        },
        "tags": ["sanity"],
    },
    "get_device_trajectory_all_valid_001": {
        "action_name": "get device trajectory",
        "function_name": "get_device_trajectory_all_valid_001",
        "parameters": [
            {
                "limit": 4,
                "filter": "6a37d750f02de99767770a2d1274c3a4e0259e98d38bd8a801949ae3972eef86",  # pragma: allowlist secret
                "days_back": 250,
                "executed_only": "True",
                "connector_guid": "05f5a5e6-6281-4582-a2c9-6d28d451cd9e",
            }
        ],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "previous_action": "",
        "tags": ["positive"],
    },
    "get_device_trajectory_connector_guid_fil_001": {
        "action_name": "get device trajectory",
        "function_name": "get_device_trajectory_connector_guid_fil_001",
        "parameters": [
            {
                "limit": "",
                "filter": "6a37d750f02de99767770a2d1274c3a4e0259e98d38bd8a801949ae3972eef86",  # pragma: allowlist secret
                "days_back": "",
                "executed_only": "True",
                "connector_guid": "05f5a5e6-6281-4582-a2c9-6d28d451cd9e",
            }
        ],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "previous_action": "",
        "tags": ["positive"],
    },
    "get_device_trajectory_connector_guid_day_001": {
        "action_name": "get device trajectory",
        "function_name": "get_device_trajectory_connector_guid_day_001",
        "parameters": [
            {
                "limit": "",
                "filter": "",
                "days_back": 250,
                "executed_only": "True",
                "connector_guid": "05f5a5e6-6281-4582-a2c9-6d28d451cd9e",
            }
        ],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "previous_action": "",
        "tags": ["positive"],
    },
    "get_device_tra_connector_guid_limit_001": {
        "action_name": "get device trajectory",
        "function_name": "get_device_tra_connector_guid_limit_001",
        "parameters": [
            {
                "limit": 4,
                "filter": "",
                "days_back": "",
                "executed_only": "True",
                "connector_guid": "05f5a5e6-6281-4582-a2c9-6d28d451cd9e",
            }
        ],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "previous_action": "",
        "tags": ["positive"],
    },
    "get_device_trajectory_executed_False_001": {
        "action_name": "get device trajectory",
        "function_name": "get_device_trajectory_executed_False_001",
        "parameters": [
            {
                "limit": 4,
                "filter": "6a37d750f02de99767770a2d1274c3a4e0259e98d38bd8a801949ae3972eef86",  # pragma: allowlist secret
                "days_back": 250,
                "executed_only": False,
                "connector_guid": "05f5a5e6-6281-4582-a2c9-6d28d451cd9e",
            }
        ],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "previous_action": "",
        "tags": ["positive"],
    },
    "get_device_trajectory_larvalue_daysback_001": {
        "action_name": "get device trajectory",
        "function_name": "get_device_trajectory_larvalue_daysback_001",
        "parameters": [
            {
                "limit": 4,
                "filter": "6a37d750f02de99767770a2d1274c3a4e0259e98d38bd8a801949ae3972eef86",  # pragma: allowlist secret
                "days_back": 100000000,
                "executed_only": "True",
                "connector_guid": "05f5a5e6-6235-4582-a2c9-6d28d451cd9e",
            }
        ],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "previous_action": "",
        "tags": ["positive"],
    },
    "get_device_trajectory_0_value_daysback_001": {
        "action_name": "get device trajectory",
        "function_name": "get_device_trajectory_0_value_daysback_001",
        "parameters": [
            {
                "limit": 4,
                "filter": "6a37d750f02de99767770a2d1274c3a4e0259e98d38bd8a801949ae3972eef86",  # pragma: allowlist secret
                "days_back": 0,
                "executed_only": False,
                "connector_guid": "05f5a5e6-6235-4582-a2c9-6d28d451cd9e",
            }
        ],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "previous_action": "",
        "tags": ["positive"],
    },
    "change_group_without_group_name_002": {
        "action_name": "change group",
        "function_name": "change_group_without_group_name_002",
        "parameters": [
            {
                "group_guid": "303d9342-64fb-4c61-bfba-b7bb8cf4fc6f",
                "group_name": "",
                "connector_guid": "05f5a5e6-6281-4582-a2c9-6d28d451cd9e",
            }
        ],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "previous_action": "",
        "tags": ["positive"],
    },
    "list_endpoints_1_000": {
        "action_name": "list endpoints",
        "function_name": "list_endpoints_1_000",
        "parameters": [{}],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "store_results": {
            "list_endpoints_1_000:action_result.data.*.data.0.connector_guid": "data.0.data.0.connector_guid"
        },
        "previous_action": "",
        "tags": ["sanity", "positive"],
    },
    "get_device_info_1_000": {
        "action_name": "get device info",
        "function_name": "get_device_info_1_000",
        "parameters": [{}],
        "parameters_with_stored_results": [
            {
                "connector_guid": "list_endpoints_1_000:action_result.data.*.data.0.connector_guid"
            }
        ],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "previous_action": "list_endpoints_1_000",
        "tags": ["sanity", "positive"],
    },
    "change_group_without_group_guid_000": {
        "action_name": "change group",
        "function_name": "change_group_without_group_guid_000",
        "parameters": [
            {
                "group_guid": "",
                "group_name": "Protect",
                "connector_guid": "05f5a5e6-6281-4582-a2c9-6d28d451cd9e",
            }
        ],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "previous_action": "",
        "tags": ["sanity", "positive"],
    },
    "get_device_trajectory_connector_guid_onl_000": {
        "action_name": "get device trajectory",
        "function_name": "get_device_trajectory_connector_guid_onl_000",
        "parameters": [
            {
                "limit": "",
                "filter": "",
                "days_back": "",
                "executed_only": "True",
                "connector_guid": "95af2a2f-44b0-4388-b02e-d92d65fa4d33",
            }
        ],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "previous_action": "",
        "tags": ["sanity", "positive"],
    },
    "get_device_info_valid_details_000": {
        "action_name": "get device info",
        "function_name": "get_device_info_valid_details_000",
        "parameters": [{"connector_guid": "05f5a5e6-6281-4582-a2c9-6d28d451cd9e"}],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "previous_action": "",
        "tags": ["sanity", "positive"],
    },
    "quarantine_device_connector_guid_valid_000": {
        "action_name": "quarantine device",
        "function_name": "quarantine_device_connector_guid_valid_000",
        "parameters": [{"connector_guid": "6de8c36b-dcc9-4c1e-80ef-c3c92ac57d4e"}],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "store_results": {
            "quarantine_device_connector_guid_valid_000:action_result.parameter.connector_guid": "parameter.connector_guid"
        },
        "previous_action": "",
        "tags": ["sanity", "positive"],
    },
    "unquarantine_device_connector_guid_valid_000": {
        "action_name": "unquarantine device",
        "function_name": "unquarantine_device_connector_guid_valid_000",
        "parameters": [{}],
        "parameters_with_stored_results": [
            {
                "connector_guid": "quarantine_device_connector_guid_valid_000:action_result.parameter.connector_guid"
            }
        ],
        "asset_name": "fireamp",
        "result_dict": {"status": "success"},
        "run_mode": "backend",
        "wait_after_action_run": 0,
        "previous_action": "quarantine_device_connector_guid_valid_000",
        "tags": ["sanity", "positive"],
    },
}
