"""Explicit allow-list of executable tools. No dynamic imports or name lookup."""
from dataclasses import dataclass
from typing import Callable, Mapping

from tools.calculator import calculate
from tools.weather import get_weather


@dataclass(frozen=True)
class ToolSpec:
    name: str
    handler: Callable
    required_args: tuple[str, ...]
    allowed_args: tuple[str, ...]
    requires_approval: bool = False


class ToolRegistry:
    def __init__(self):
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if not isinstance(spec, ToolSpec) or not spec.name or not callable(spec.handler):
            raise ValueError("invalid tool specification")
        key = spec.name.casefold()
        if key in self._tools:
            raise ValueError(f"tool already registered: {spec.name}")
        if not set(spec.required_args).issubset(spec.allowed_args):
            raise ValueError("required arguments must be included in allowed arguments")
        self._tools[key] = spec

    def get(self, name: str) -> ToolSpec | None:
        if not isinstance(name, str):
            return None
        return self._tools.get(name.casefold())

    @classmethod
    def default(cls):
        registry = cls()
        registry.register(ToolSpec(
            name="calculator",
            handler=calculate,
            required_args=("expression",),
            allowed_args=("expression",),
        ))
        registry.register(ToolSpec(
            name="weather",
            handler=get_weather,
            required_args=("city",),
            allowed_args=("city",),
        ))
        return registry
