"""Safe, deterministic AST-based expression evaluator for TRACE YAML rules."""

from __future__ import annotations

import ast
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any


class RuleExpressionError(ValueError):
    """Raised when a YAML rule contains invalid or disallowed syntax."""


def _days_since(value: Any, *, now: datetime | None = None) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
    elif isinstance(value, datetime):
        dt = value
    else:
        return None

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    ref = (now or datetime.now(UTC)).astimezone(UTC)
    return max(0.0, (ref - dt.astimezone(UTC)).total_seconds() / 86400.0)


def _lookup_attr(obj: Any, attr: str) -> Any:
    if isinstance(obj, dict):
        return obj.get(attr)
    if obj is None:
        return None
    return getattr(obj, attr, None)


def _safe_compare(op: ast.cmpop, left: Any, right: Any) -> bool:
    if isinstance(op, ast.Eq):
        return bool(left == right)
    if isinstance(op, ast.NotEq):
        return bool(left != right)
    if isinstance(op, ast.In):
        if right is None:
            return False
        try:
            return left in right
        except TypeError:
            return False
    if isinstance(op, ast.NotIn):
        if right is None:
            return True
        try:
            return left not in right
        except TypeError:
            return True

    if left is None or right is None:
        return False
    try:
        if isinstance(op, ast.Lt):
            return bool(left < right)
        if isinstance(op, ast.LtE):
            return bool(left <= right)
        if isinstance(op, ast.Gt):
            return bool(left > right)
        if isinstance(op, ast.GtE):
            return bool(left >= right)
    except TypeError:
        return False
    raise RuleExpressionError(f"Unsupported comparison operator: {type(op).__name__}")


def _eval_node(
    node: ast.AST,
    *,
    ctx: dict[str, Any],
    funcs: dict[str, Callable[..., Any]],
) -> Any:
    if isinstance(node, ast.Expression):
        return _eval_node(node.body, ctx=ctx, funcs=funcs)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in {"true", "True"}:
            return True
        if node.id in {"false", "False"}:
            return False
        if node.id in {"none", "None", "null"}:
            return None
        return ctx.get(node.id)
    if isinstance(node, ast.List):
        return [_eval_node(elt, ctx=ctx, funcs=funcs) for elt in node.elts]
    if isinstance(node, ast.Tuple):
        return tuple(_eval_node(elt, ctx=ctx, funcs=funcs) for elt in node.elts)
    if isinstance(node, ast.Attribute):
        base = _eval_node(node.value, ctx=ctx, funcs=funcs)
        return _lookup_attr(base, node.attr)
    if isinstance(node, ast.Subscript):
        base = _eval_node(node.value, ctx=ctx, funcs=funcs)
        key = _eval_node(node.slice, ctx=ctx, funcs=funcs)
        if isinstance(base, dict):
            return base.get(key)
        if isinstance(base, (list, tuple)) and isinstance(key, int):
            return base[key] if 0 <= key < len(base) else None
        return None
    if isinstance(node, ast.UnaryOp):
        operand = _eval_node(node.operand, ctx=ctx, funcs=funcs)
        if isinstance(node.op, ast.Not):
            return not bool(operand)
        if isinstance(node.op, ast.USub) and isinstance(operand, (int, float)):
            return -operand
        raise RuleExpressionError(f"Unsupported unary operator: {type(node.op).__name__}")
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            return all(bool(_eval_node(val_node, ctx=ctx, funcs=funcs)) for val_node in node.values)
        if isinstance(node.op, ast.Or):
            return any(bool(_eval_node(val_node, ctx=ctx, funcs=funcs)) for val_node in node.values)
        raise RuleExpressionError(f"Unsupported boolean operator: {type(node.op).__name__}")
    if isinstance(node, ast.Compare):
        left = _eval_node(node.left, ctx=ctx, funcs=funcs)
        for op, comparator in zip(node.ops, node.comparators, strict=True):
            right = _eval_node(comparator, ctx=ctx, funcs=funcs)
            if not _safe_compare(op, left, right):
                return False
            left = right
        return True
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name):
            raise RuleExpressionError("Only named allowlisted helper functions may be called")
        fn = funcs.get(node.func.id)
        if fn is None:
            raise RuleExpressionError(f"Disallowed function in rule expression: {node.func.id}")
        args = [_eval_node(a, ctx=ctx, funcs=funcs) for a in node.args]
        kwargs = {
            kw.arg: _eval_node(kw.value, ctx=ctx, funcs=funcs) for kw in node.keywords if kw.arg
        }
        return fn(*args, **kwargs)
    raise RuleExpressionError(f"Disallowed AST node in rule expression: {type(node).__name__}")


def compile_expression(expr: str) -> ast.Expression:
    """Parse and validate a rule expression into an AST without executing it."""
    try:
        parsed = ast.parse(expr.strip(), mode="eval")
    except SyntaxError as exc:
        raise RuleExpressionError(f"Invalid rule expression {expr!r}: {exc}") from exc
    return parsed


def evaluate_expression(
    expr: str,
    *,
    ctx: dict[str, Any],
    triggered_by_group: dict[str, set[str]] | None = None,
    reference_time: datetime | None = None,
) -> bool:
    """Safely evaluate a YAML rule expression against the context dict."""
    tree = compile_expression(expr)
    group_map = triggered_by_group or {}

    def _flag(rule_id: str) -> bool:
        return any(rule_id in ids for ids in group_map.values())

    def _any_flag(group: str | None = None) -> bool:
        if group is None:
            return any(bool(ids) for ids in group_map.values())
        return bool(group_map.get(group))

    def _len(obj: Any) -> int:
        if obj is None:
            return 0
        try:
            return len(obj)
        except TypeError:
            return 0

    funcs: dict[str, Callable[..., Any]] = {
        "days_since": lambda val: _days_since(val, now=reference_time),
        "len": _len,
        "flag": _flag,
        "any_flag": _any_flag,
    }
    return bool(_eval_node(tree, ctx=ctx, funcs=funcs))
