"""Strict condition DSL for declarative scenarios; never evaluates Python."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any


class ConditionError(ValueError):
    """Raised when a condition is malformed or uses an unsupported operator."""


_MISSING = object()
_OPERATORS = frozenset({"eq", "ne", "in", "contains", "exists", "gt", "gte", "lt", "lte"})


def _path_value(context: Mapping[str, Any], path: Any) -> Any:
    if not isinstance(path, str) or not path or any(not part for part in path.split(".")):
        raise ConditionError("condition path must be a non-empty dotted string")
    value: Any = context
    for part in path.split("."):
        if isinstance(value, Mapping) and part in value:
            value = value[part]
        else:
            return _MISSING
    return value


def validate_condition(condition: Any) -> None:
    """Validate the complete condition tree without evaluation or short-circuiting."""
    if not isinstance(condition, Mapping):
        raise ConditionError("condition must be a mapping")
    keys = set(condition)
    if "all" in condition:
        if keys != {"all"}:
            raise ConditionError("all condition accepts only the all key")
        items = condition["all"]
        if not isinstance(items, list):
            raise ConditionError("all must be a list")
        for item in items:
            validate_condition(item)
        return
    if "any" in condition:
        if keys != {"any"}:
            raise ConditionError("any condition accepts only the any key")
        items = condition["any"]
        if not isinstance(items, list):
            raise ConditionError("any must be a list")
        for item in items:
            validate_condition(item)
        return
    if "not" in condition:
        if keys != {"not"}:
            raise ConditionError("not condition accepts only the not key")
        validate_condition(condition["not"])
        return

    if keys - {"path", "op", "value"} or not {"path", "op"} <= keys:
        raise ConditionError("comparison condition requires path, op, and optional value")
    _path_value({}, condition["path"])
    op = condition["op"]
    if not isinstance(op, str) or op not in _OPERATORS:
        raise ConditionError(f"unsupported operator: {op!r}")
    if op != "exists" and "value" not in condition:
        raise ConditionError(f"operator {op!r} requires value")
    if op == "exists" and "value" in condition and type(condition["value"]) is not bool:
        raise ConditionError("value for exists must be a boolean")
    if op == "in" and not isinstance(condition["value"], list):
        raise ConditionError("value for in must be a list")
    if op in {"gt", "gte", "lt", "lte"}:
        value = condition["value"]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConditionError(f"value for {op} must be numeric")


def evaluate_condition(condition: Any, context: Mapping[str, Any]) -> bool:
    """Evaluate conditions against facts after validating the entire expression."""
    validate_condition(condition)
    if not isinstance(context, Mapping):
        raise ConditionError("condition context must be a mapping")
    return _evaluate_validated(condition, context)


def _evaluate_validated(condition: Mapping[str, Any], context: Mapping[str, Any]) -> bool:
    if "all" in condition:
        return all(_evaluate_validated(item, context) for item in condition["all"])
    if "any" in condition:
        return any(_evaluate_validated(item, context) for item in condition["any"])
    if "not" in condition:
        return not _evaluate_validated(condition["not"], context)

    actual = _path_value(context, condition["path"])
    op = condition["op"]
    expected = condition.get("value")
    if op == "exists":
        return (actual is not _MISSING) is condition.get("value", True)
    if actual is _MISSING:
        return False
    return _evaluate_comparison(actual, op, expected)


def _evaluate_comparison(actual: Any, op: str, expected: Any) -> bool:
    if op == "eq":
        return actual == expected
    if op == "ne":
        return actual != expected
    if op == "in":
        if expected is None:
            return False
        return actual in expected
    if op == "contains":
        return expected in actual if isinstance(actual, (str, list, tuple, set, frozenset, dict)) else False
    if op in {"gt", "gte", "lt", "lte"}:
        if (isinstance(actual, bool) or not isinstance(actual, (int, float))
                or isinstance(expected, bool) or not isinstance(expected, (int, float))):
            return False
        return {
            "gt": actual > expected, "gte": actual >= expected,
            "lt": actual < expected, "lte": actual <= expected,
        }[op]
    raise ConditionError(f"unsupported operator: {op}")
