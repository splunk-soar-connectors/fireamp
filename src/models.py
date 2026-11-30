# Copyright (c) 2026 Splunk Inc.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software distributed
# under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
# CONDITIONS OF ANY KIND, either express or implied. See the License for the
# specific language governing permissions and limitations under the License.
from typing import Any

from pydantic import (
    ConfigDict,
    SerializerFunctionWrapHandler,
    model_serializer,
    model_validator,
)
from soar_sdk.action_results import ActionOutput


class APIResponse(ActionOutput):
    # Computer fields vary by OS/connector version, and events have subtype-specific
    # payloads (including arbitrary command-line environment variable names). Keep
    # these API-supplied extensions while declaring known recommendation fields in
    # each action module. Preserve omitted fields across vendor response models:
    # legacy passed response objects through without adding nulls. Summary models
    # use the closed standard ActionOutput.
    # Numeric identifiers can appear in fields historically declared as strings;
    # Pydantic coercion preserves that contract without custom schema generation.
    model_config = ConfigDict(extra="allow", coerce_numbers_to_str=True)

    @model_validator(mode="before")
    @classmethod
    def _apply_optional_defaults(cls, values: Any) -> Any:
        # ActionOutput normally inserts every omitted optional field as None.
        return values

    @model_serializer(mode="wrap")
    def serialize_sparse_response(
        self, handler: SerializerFunctionWrapHandler
    ) -> dict[str, Any]:
        serialized = handler(self)
        allowed = set(self.model_extra or {})
        for name in self.model_fields_set:
            field = type(self).model_fields.get(name)
            allowed.add(
                field.serialization_alias or field.alias or name if field else name
            )
        return {key: value for key, value in serialized.items() if key in allowed}


class SparseAPIResponse(APIResponse):
    """Named base for response shapes whose fields are explicitly API-sparse."""
