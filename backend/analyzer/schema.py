"""
Infers a JSON Schema (OpenAPI 3.0 flavour) from example JSON bodies and merges
schemas seen across many requests.

Merging rules
- object + object: union of properties; a property is "required" only if it
  appeared in every sample.
- integer + number -> number.
- anything + null -> same schema with nullable: true.
- two different types -> oneOf [a, b].
"""

from __future__ import annotations

import re
from typing import Any

FORMATS = [
    ("uuid", re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")),
    ("date-time", re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$")),
    ("date", re.compile(r"^\d{4}-\d{2}-\d{2}$")),
    ("email", re.compile(r"^[^@\s]+@[^@\s]+\.[a-zA-Z]{2,}$")),
    ("uri", re.compile(r"^https?://\S+$")),
]
MAX_ITEMS = 20  # only look at the first items of long arrays


def infer(value: Any) -> dict[str, Any]:
    if value is None:
        return {"nullable": True}
    if isinstance(value, bool):  # bool before int: True is an int in Python
        return {"type": "boolean"}
    if isinstance(value, int):
        return {"type": "integer"}
    if isinstance(value, float):
        return {"type": "number"}
    if isinstance(value, str):
        schema: dict[str, Any] = {"type": "string"}
        fmt = next((name for name, rx in FORMATS if rx.match(value)), None)
        if fmt:
            schema["format"] = fmt
        return schema
    if isinstance(value, list):
        items: dict[str, Any] | None = None
        for item in value[:MAX_ITEMS]:
            items = merge(items, infer(item))
        return {"type": "array", "items": items or {}}
    if isinstance(value, dict):
        return {
            "type": "object",
            "properties": {k: infer(v) for k, v in value.items()},
            "required": sorted(value.keys()),
        }
    return {}


def merge(a: dict[str, Any] | None, b: dict[str, Any] | None) -> dict[str, Any]:
    if a is None:
        return b or {}
    if b is None:
        return a
    # Null only tells us the field can be null.
    if a == {"nullable": True}:
        return {**b, "nullable": True}
    if b == {"nullable": True}:
        return {**a, "nullable": True}
    nullable = a.get("nullable") or b.get("nullable")
    ta, tb = a.get("type"), b.get("type")

    if ta == tb == "object":
        props_a, props_b = a.get("properties", {}), b.get("properties", {})
        merged: dict[str, Any] = {
            "type": "object",
            "properties": {k: merge(props_a.get(k), props_b.get(k)) for k in {**props_a, **props_b}},
            "required": sorted(set(a.get("required", [])) & set(b.get("required", []))),
        }
    elif ta == tb == "array":
        merged = {"type": "array", "items": merge(a.get("items"), b.get("items"))}
    elif ta == tb:
        merged = dict(a)
        if a.get("format") != b.get("format"):
            merged.pop("format", None)  # formats disagree: drop the claim
    elif {ta, tb} == {"integer", "number"}:
        merged = {"type": "number"}
    else:
        options = a.get("oneOf", [a]) + [s for s in b.get("oneOf", [b]) if s not in a.get("oneOf", [a])]
        merged = {"oneOf": options}
    if nullable:
        merged["nullable"] = True
    return merged
