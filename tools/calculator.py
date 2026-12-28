"""Safe, bounded arithmetic tool for the QSAF demo executor.

This module never calls eval() or exec(). It accepts arithmetic expressions only.
"""
import ast
import math


_ALLOWED = (
    ast.Expression, ast.Constant, ast.BinOp, ast.UnaryOp,
    ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow,
    ast.UAdd, ast.USub,
)


def calculate(expression: str):
    if not isinstance(expression, str) or not expression.strip():
        raise ValueError("expression must be a non-empty string")
    if len(expression) > 200:
        raise ValueError("expression is too long")
    try:
        tree = ast.parse(expression, mode="eval")
    except (SyntaxError, ValueError, RecursionError) as exc:
        raise ValueError("invalid arithmetic expression") from exc

    nodes = list(ast.walk(tree))
    if len(nodes) > 80 or any(not isinstance(n, _ALLOWED) for n in nodes):
        raise ValueError("expression contains unsupported operations")
    for node in nodes:
        if isinstance(node, ast.Constant) and type(node.value) not in (int, float):
            raise ValueError("only numeric constants are allowed")
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow):
            if not isinstance(node.right, ast.Constant) or type(node.right.value) not in (int, float):
                raise ValueError("exponent must be a numeric constant")
            if abs(node.right.value) > 10:
                raise ValueError("exponent is outside the safe limit")

    def visit(node):
        if isinstance(node, ast.Expression):
            return visit(node.body)
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.UnaryOp):
            value = visit(node.operand)
            return value if isinstance(node.op, ast.UAdd) else -value
        if isinstance(node, ast.BinOp):
            left, right = visit(node.left), visit(node.right)
            operations = {
                ast.Add: lambda: left + right,
                ast.Sub: lambda: left - right,
                ast.Mult: lambda: left * right,
                ast.Div: lambda: left / right,
                ast.FloorDiv: lambda: left // right,
                ast.Mod: lambda: left % right,
                ast.Pow: lambda: left ** right,
            }
            try:
                result = operations[type(node.op)]()
            except (ArithmeticError, OverflowError) as exc:
                raise ValueError("arithmetic operation failed") from exc
            if isinstance(result, (int, float)) and (not math.isfinite(float(result)) or abs(result) > 10**100):
                raise ValueError("result is outside the safe numeric range")
            return result
        raise ValueError("unsupported expression")

    return visit(tree)
