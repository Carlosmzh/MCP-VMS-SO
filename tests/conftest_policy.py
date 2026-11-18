"""
tests/conftest_policy.py - Helpers AST compartidos para tests de política.

Provee utilidades para parsear módulos de tools y extraer herramientas
registradas vía @mcp.tool() dentro de register(...).
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator


@dataclass
class ToolInfo:
    name: str
    lineno: int
    file: str  # repo-relative posix path
    has_confirm_param: bool
    has_acknowledge_param: bool
    calls_require_confirmation: bool
    calls_require_double_confirm: bool
    is_l2: bool
    ps_command_vars: set[str]
    is_linux_shell: bool


def repo_root() -> Path:
    """Raíz del repositorio."""
    return Path(__file__).resolve().parent.parent


def rel(p: Path) -> str:
    """Ruta relativa al repo en formato posix."""
    root = repo_root()
    try:
        r = p.resolve().relative_to(root)
    except Exception:
        r = p
    return r.as_posix()


TOOLS_PACKAGE_DIR: Path = repo_root() / "tools"


def iter_tool_modules() -> Iterator[Path]:
    """Itera todos los módulos .py de tools/ excluyendo __init__ y __pycache__."""
    tools_dir = TOOLS_PACKAGE_DIR
    if not tools_dir.exists():
        return
    for p in tools_dir.rglob("*.py"):
        if p.name == "__init__.py":
            continue
        if "__pycache__" in p.parts:
            continue
        yield p


def parse_module(path: Path) -> ast.Module:
    """Parsea el módulo y devuelve ast.Module."""
    source = path.read_text(encoding="utf-8", errors="replace")
    return ast.parse(source, filename=str(path))


def _is_tool_decorator(dec: ast.AST) -> bool:
    """Detecta decorador @mcp.tool(), @mcp.tool o @tool."""
    if isinstance(dec, ast.Call):
        func = dec.func
        if isinstance(func, ast.Attribute):
            return func.attr == "tool"
        if isinstance(func, ast.Name):
            return func.id == "tool"
        return False
    if isinstance(dec, ast.Attribute):
        return dec.attr == "tool"
    if isinstance(dec, ast.Name):
        return dec.id == "tool"
    return False


def _is_register_call(node: ast.AST) -> bool:
    """Detecta llamada register(...) o register_linux_tools(...)."""
    if isinstance(node, ast.Call):
        f = node.func
        if isinstance(f, ast.Name):
            return f.id.startswith("register")
        if isinstance(f, ast.Attribute):
            return f.attr.startswith("register")
    return False


def _extract_ps_command_vars(func: ast.FunctionDef) -> set[str]:
    """Extrae nombres interpolados en f-strings asignadas a vars tipo command/cmd/script."""
    vars_found: set[str] = set()
    for node in ast.walk(func):
        if isinstance(node, ast.Assign):
            targets = node.targets
            if len(targets) == 1 and isinstance(targets[0], ast.Name):
                tname = targets[0].id.lower()
                if tname in ("command", "cmd", "script", "pscommand", "ps_cmd"):
                    # buscar FormattedValue con Name
                    for fv in ast.walk(node.value):
                        if isinstance(fv, ast.FormattedValue) and isinstance(fv.value, ast.Name):
                            vars_found.add(fv.value.id)
        # también si se pasa directamente
        if isinstance(node, ast.Call):
            for arg in node.args:
                for fv in ast.walk(arg):
                    if isinstance(fv, ast.FormattedValue) and isinstance(fv.value, ast.Name):
                        # heurístico: si aparece en contexto de build_ssh_args/run_process
                        pass  # no obligatorio; cubrimos asignaciones
    return vars_found


def extract_registered_tools(path: Path) -> dict[str, ToolInfo]:
    """
    Extrae herramientas registradas.

    Busca FunctionDefs decoradas con @tool (o mcp.tool) que estén
    dentro del cuerpo de una función register(...).
    """
    mod = parse_module(path)
    tools: dict[str, ToolInfo] = {}
    relpath = rel(path)

    # Encontrar funciones register
    for node in ast.walk(mod):
        if isinstance(node, ast.FunctionDef) and node.name.startswith("register"):
            # buscar tools dentro de este register
            for item in node.body:
                # puede ser FunctionDef con decoradores
                if isinstance(item, ast.FunctionDef):
                    # tiene decorador tool?
                    has_tool_dec = any(_is_tool_decorator(d) for d in item.decorator_list)
                    if not has_tool_dec:
                        continue
                    name = item.name
                    lineno = item.lineno
                    # params
                    has_confirm = any(p.arg == "confirm" for p in item.args.args)
                    has_ack = any(p.arg == "acknowledge" for p in item.args.args)
                    # buscar llamadas require_confirmation / require_double_confirm
                    calls_req_conf = False
                    calls_req_dbl = False
                    for n in ast.walk(item):
                        if isinstance(n, ast.Call):
                            f = n.func
                            if isinstance(f, ast.Name):
                                if f.id == "require_confirmation":
                                    calls_req_conf = True
                                if f.id == "require_double_confirm":
                                    calls_req_dbl = True
                            if isinstance(f, ast.Attribute):
                                if f.attr == "require_confirmation":
                                    calls_req_conf = True
                                if f.attr == "require_double_confirm":
                                    calls_req_dbl = True
                    is_l2 = calls_req_dbl
                    ps_vars = _extract_ps_command_vars(item)
                    is_linux = "linux" in relpath.split("/")
                    tools[name] = ToolInfo(
                        name=name,
                        lineno=lineno,
                        file=relpath,
                        has_confirm_param=has_confirm,
                        has_acknowledge_param=has_ack,
                        calls_require_confirmation=calls_req_conf,
                        calls_require_double_confirm=calls_req_dbl,
                        is_l2=is_l2,
                        ps_command_vars=ps_vars,
                        is_linux_shell=is_linux,
                    )
    return tools
