"""
core/policy.py - Capa de aplicación de la política de seguridad (Fase 3).

Este módulo es lo que convierte las listas de `core/constants.py` de
documentación muerta en una política REALmente aplicada:

    L0  READONLY_TOOLS        -> solo lectura, sin confirmación
    L1  DESTRUCTIVE_TOOLS     -> exige confirm=true
    L2  IRREVERSIBLE_TOOLS    -> doble confirmación (la tool ya la pide)

Antes de este módulo la taxonomía era decorativa: `is_destructive()` nunca
se llamaba y cada tool llamaba a `require_confirmation()` por su cuenta, con
lo que `start_service`, `restart_service`, `enable_user` y `flush_dns`
mutaban estado sin ninguna puerta. Aquí se aplica el DENY-BY-DEFAULT: una
tool que no esté declarada en ninguna de las tres listas se pone en
CUARENTENA y se elimina del registro.

Variables de entorno (se leen en tiempo de llamada, para que los tests
puedan hacer monkeypatch):

    MCP_READONLY=1        -> conserva solo L0.
    MCP_ALLOWLIST=a,b,c   -> conserva solo esas (respeta READONLY).
    MCP_STRICT_POLICY=1   -> el quarantine lanza error en vez de avisar.
"""

from __future__ import annotations

import functools
import inspect
import logging
import os
from dataclasses import dataclass, field

from .constants import (
    DESTRUCTIVE_TOOLS,
    IRREVERSIBLE_TOOLS,
    READONLY_TOOLS,
)

logger = logging.getLogger(__name__)

# Niveles, de más a menos restrictivo. El orden importa: tool_policy()
# resuelve L2 antes que L1 para el solapamiento deliberado de las tools de
# cambio de red (set_ip_address*, set_dns_server*), donde gana siempre la
# clasificación más restrictiva.
LEVEL_L2 = "L2"
LEVEL_L1 = "L1"
LEVEL_L0 = "L0"


class PolicyError(Exception):
    """Error de política: tool no declarada, configuración inválida o
    violación estricta de la taxonomía."""


# =============================================================================
# CLASIFICACIÓN
# =============================================================================

def tool_policy(tool_name: str) -> str:
    """
    Devuelve 'L2', 'L1' o 'L0' para una tool.

    Lanza PolicyError si la tool no está declarada en ninguna de las tres
    listas: ese es el deny-by-default (una tool sin clasificar no se
    ejecuta, se pone en cuarentena en apply_policy).
    """
    name = str(tool_name)
    if name in IRREVERSIBLE_TOOLS:
        return LEVEL_L2
    if name in DESTRUCTIVE_TOOLS:
        return LEVEL_L1
    if name in READONLY_TOOLS:
        return LEVEL_L0
    raise PolicyError(
        f"La herramienta '{name}' no está declarada en ninguna lista de "
        "core/constants.py. Toda tool registrada debe aparecer en "
        "READONLY_TOOLS, DESTRUCTIVE_TOOLS o IRREVERSIBLE_TOOLS; declárala "
        "antes de registrarla (si es una fuga, lo correcto es marcarla L1/L2)."
    )


def is_allowed(tool_name: str) -> bool:
    """True si la tool está declarada en alguna de las tres listas."""
    return str(tool_name) in (
        READONLY_TOOLS | DESTRUCTIVE_TOOLS | IRREVERSIBLE_TOOLS
    )


def gated_names() -> list[str]:
    """Nombres de todas las tools que exigen confirmación (L1 + L2)."""
    return sorted(DESTRUCTIVE_TOOLS | IRREVERSIBLE_TOOLS)


def level_names(level: str) -> list[str]:
    """Nombres declarados en un nivel concreto ('L0', 'L1' o 'L2')."""
    if level == LEVEL_L2:
        return sorted(IRREVERSIBLE_TOOLS)
    if level == LEVEL_L1:
        # Exclusive: una tool en ambos conjuntos se cuenta solo como L2.
        return sorted(DESTRUCTIVE_TOOLS - IRREVERSIBLE_TOOLS)
    if level == LEVEL_L0:
        return sorted(READONLY_TOOLS)
    raise PolicyError(f"Nivel desconocido: {level!r}. Usa 'L0', 'L1' o 'L2'.")


# =============================================================================
# GATE L1
# =============================================================================

def _accepts_confirm(fn) -> bool:
    """True si fn puede recibir el argumento `confirm` (explícito o **kwargs)."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):  # pragma: no cover - callable exótico
        return True
    for param in params.values():
        if param.kind is inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == "confirm" and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _wrap_l1(tool, level: str) -> bool:
    """
    Envuelve tool.fn para exigir confirm en L1. Muta tool.fn in-place.

    El parámetro `confirm` vive DENTRO de la firma de cada tool, así que el
    wrapper no puede inyectarlo. No hace falta: FastMCP entrega los argumentos
    del protocolo a `call_tool(key, arguments)` como dict, de modo que el
    wrapper VE `confirm` en kwargs. El wrapper solo VERIFICA su presencia; la
    tool sigue haciendo su propio require_confirmation() (doble barrera).

    Para L2 no se añade nada: la tool ya llama a require_double_confirm con
    sus cuatro frenos y RETORNA un dict dry_run en vez de lanzar. Duplicar el
    check aquí rompería ese contrato (el agente debe poder leer el dry_run).

    Devuelve True si el wrapper se aplicó, False si la tool no puede recibir
    `confirm` (mutadores hoy sin gate propio: declararlos en L1 sin
    envolverlos es la opción segura; envolverlos los dejaría inservibles).
    """
    if level != LEVEL_L1:
        return False

    original = getattr(tool, "fn", None)
    if original is None:  # pragma: no cover - tool malformado
        logger.warning(
            "apply_policy: la tool '%s' no tiene .fn; no se puede aplicar el gate L1.",
            getattr(tool, "name", "?"),
        )
        return False

    if not _accepts_confirm(original):
        # Mutador declarado L1 pero SIN parámetro confirm en su firma: el
        # wrapper levantaría siempre y dejaría la tool inservible. Se deja
        # pasar y se reporta como riesgo (ver PolicyReport.ungated_l1).
        return False

    # Idempotencia: apply_policy puede llamarse más de una vez sobre el mismo
    # servidor (p. ej. un reload). Reenvolver añadiría otra capa de gate sin
    # aportar nada; se marca el wrapper para no duplicarlo.
    if getattr(original, "_mcp_policy_gated", False):
        return True

    @functools.wraps(original)
    def gated(*args, **kwargs):
        if not kwargs.get("confirm", False):
            raise ValueError(
                f"La herramienta '{tool.name}' es destructiva (L1): "
                f"debes pasar confirm=true para ejecutarla."
            )
        return original(*args, **kwargs)

    gated._mcp_policy_gated = True
    gated._mcp_policy_level = LEVEL_L1
    tool.fn = gated
    return True


# =============================================================================
# REPORTE
# =============================================================================

@dataclass
class PolicyReport:
    """Resultado de aplicar la política: qué se vio, qué se quitó y por qué."""

    total: int = 0
    by_level: dict[str, int] = field(default_factory=dict)
    quarantined: list[str] = field(default_factory=list)
    removed_readonly: list[str] = field(default_factory=list)
    removed_allowlist: list[str] = field(default_factory=list)
    wrapped_l1: list[str] = field(default_factory=list)
    ungated_l1: list[str] = field(default_factory=list)
    readonly_mode: bool = False
    allowlist: list[str] = field(default_factory=list)
    allowlist_unknown: list[str] = field(default_factory=list)
    strict: bool = False
    notes: list[str] = field(default_factory=list)

    @property
    def exposed(self) -> int:
        """Tools que quedan registradas tras aplicar la política."""
        return (
            self.total
            - len(self.quarantined)
            - len(self.removed_readonly)
            - len(self.removed_allowlist)
        )

    def summary(self) -> str:
        """Resumen legible en español para el log de arranque."""
        lines = [
            "Política aplicada: "
            f"{self.total} tool(s) registrada(s); "
            f"L0={self.by_level.get(LEVEL_L0, 0)} "
            f"L1={self.by_level.get(LEVEL_L1, 0)} "
            f"L2={self.by_level.get(LEVEL_L2, 0)}.",
        ]
        if self.quarantined:
            lines.append(
                f"  CUARENTENA ({len(self.quarantined)}): tool(s) sin declarar en "
                f"core/constants.py, eliminadas del registro: "
                f"{', '.join(self.quarantined)}."
            )
        else:
            lines.append("  CUARENTENA: 0 (toda tool registrada está declarada).")
        if self.readonly_mode:
            lines.append(
                f"  MODO READ-ONLY (MCP_READONLY=1): eliminadas "
                f"{len(self.removed_readonly)} tool(s) L1/L2; solo queda L0."
            )
        if self.allowlist:
            lines.append(
                f"  ALLOWLIST (MCP_ALLOWLIST): {len(self.allowlist)} nombre(s); "
                f"eliminadas {len(self.removed_allowlist)} tool(s)."
            )
        if self.allowlist_unknown:
            lines.append(
                f"  AVISO: {len(self.allowlist_unknown)} nombre(s) de "
                f"MCP_ALLOWLIST no coinciden con ninguna tool registrada y "
                f"permitida (¿typo? ¿eliminada por MCP_READONLY o cuarentena?) "
                f"-> ignorados: {', '.join(self.allowlist_unknown)}."
            )
        if self.wrapped_l1:
            lines.append(
                f"  Gate L1 aplicado (wrapper confirm=true) a "
                f"{len(self.wrapped_l1)} tool(s)."
            )
        if self.ungated_l1:
            lines.append(
                f"  AVISO: {len(self.ungated_l1)} tool(s) declaradas L1 sin "
                f"parámetro `confirm` en su firma: no se pueden envolver sin "
                f"dejarlas inservibles y siguen sin gate propio -> "
                f"{', '.join(self.ungated_l1)}."
            )
        if self.strict:
            lines.append("  Modo estricto (MCP_STRICT_POLICY=1) activo.")
        lines.extend(f"  {note}" for note in self.notes)
        lines.append(f"  Tools expuestas tras la política: {self.exposed}.")
        return "\n".join(lines)


# =============================================================================
# APLICACIÓN
# =============================================================================

def _tools_dict(mcp_instance):
    """Devuelve el dict[str, Tool] plano de tools registradas, o None.

    OJO: NO se usa mcp.get_tools() porque es async y apply_policy es sync.
    Se lee el dict interno directamente. Si la estructura interna de FastMCP
    cambia (deriva de versión), se devuelve None y se avisa por log en vez de
    reventar el arranque del servidor.
    """
    manager = getattr(mcp_instance, "_tool_manager", None)
    if manager is None:
        return None
    tools = getattr(manager, "_tools", None)
    if tools is None or not hasattr(tools, "items"):
        return None
    return tools


def _env_flag(name: str) -> bool:
    """Lee una bandera booleana de entorno en tiempo de llamada."""
    return str(os.environ.get(name, "") or "").strip().lower() in (
        "1", "true", "yes", "on", "si", "sí",
    )


def _env_allowlist() -> list[str]:
    """Normaliza MCP_ALLOWLIST: split por comas + strip; '' = no definido."""
    raw = os.environ.get("MCP_ALLOWLIST", "")
    if raw is None:
        return []
    return [part.strip() for part in str(raw).split(",") if part.strip()]


def _validate_allowlist(
    allowlist: list[str], available: set[str]
) -> tuple[list[str], list[str]]:
    """Separa MCP_ALLOWLIST en (válidos, desconocidos) contra `available`.

    Sin este contraste, un typo en MCP_ALLOWLIST ('read_flie' por 'read_file')
    se traducía en un registro VACÍO de tools: el servidor arrancaba, no
    exponía ninguna y el operador no tenía ni una pista de por qué. Aquí cada
    nombre se contrasta con las tools que realmente sobrevivieron a la
    cuarentena y a MCP_READONLY, y cada entrada inválida se nombra en un
    WARNING para que el typo quede a la vista.

    Se conserva el orden de MCP_ALLOWLIST y se colapsan los duplicados.
    """
    valid: list[str] = []
    unknown: list[str] = []
    for name in allowlist:  # ya viene normalizada (strip) de _env_allowlist
        if name in available:
            if name not in valid:
                valid.append(name)
        elif name not in unknown:
            unknown.append(name)
    return valid, unknown


def apply_policy(mcp_instance) -> PolicyReport:
    """
    Aplica la política a todas las tools registradas.

    1. Enumera mcp_instance._tool_manager._tools (dict[str, Tool] plano).
    2. Clasifica cada una con tool_policy().
    3. Las no declaradas -> QUARANTINE: se eliminan de _tools y se registran
       en el reporte. No rompen el arranque por defecto.
    4. Aplica MCP_READONLY=1 -> elimina todo lo que no sea L0.
    5. Aplica MCP_ALLOWLIST=a,b,c -> conserva solo esas (además respeta
       READONLY). Cada nombre se contrasta contra las tools disponibles: los
       desconocidos se nombran en un WARNING y, si TODOS lo son, se lanza
       PolicyError (un registro vacío nunca es intencional).
    6. Envuelve con _wrap_l1 las L1 que sobrevivan.
    7. MCP_STRICT_POLICY=1 -> convierte el quarantine en raise (el servidor
       no arranca).
    """
    report = PolicyReport()

    tools = _tools_dict(mcp_instance)
    if tools is None:
        logger.warning(
            "apply_policy: no se encuentra _tool_manager._tools en la "
            "instancia MCP (posible cambio de versión de FastMCP). La "
            "política NO se aplica y el servidor arranca sin ella. Revisa "
            "core/policy.py si esperabas ver el reporte de política."
        )
        report.notes.append(
            "apply_policy no encontró _tool_manager._tools; política no aplicada."
        )
        return report

    readonly_mode = _env_flag("MCP_READONLY")
    allowlist = _env_allowlist()
    strict = _env_flag("MCP_STRICT_POLICY")
    report.readonly_mode = readonly_mode
    report.allowlist = allowlist
    report.strict = strict

    # --- 2. clasificar (sobre una copia de las claves: vamos a borrar) ---
    levels: dict[str, str] = {}
    for name in list(tools.keys()):
        try:
            levels[name] = tool_policy(name)
        except PolicyError:
            levels[name] = ""

    report.total = len(levels)
    for level in (LEVEL_L0, LEVEL_L1, LEVEL_L2):
        report.by_level[level] = sum(1 for v in levels.values() if v == level)

    # --- 3. cuarentena (deny-by-default) ---
    quarantined = sorted(n for n, lv in levels.items() if not lv)
    if quarantined and strict:
        raise PolicyError(
            f"MCP_STRICT_POLICY=1 y hay {len(quarantined)} tool(s) sin declarar "
            f"en core/constants.py: {', '.join(quarantined)}. Decláralas en "
            "READONLY_TOOLS, DESTRUCTIVE_TOOLS o IRREVERSIBLE_TOOLS, o quita "
            "MCP_STRICT_POLICY para ponerlas en cuarentena sin fallar."
        )
    for name in quarantined:
        tools.pop(name, None)
        levels.pop(name, None)
    report.quarantined = quarantined
    if quarantined:
        logger.warning(
            "apply_policy: %d tool(s) en cuarentena por no estar declaradas: %s",
            len(quarantined), ", ".join(quarantined),
        )

    # --- 4. modo read-only: fuera todo lo que no sea L0 ---
    if readonly_mode:
        for name in list(tools.keys()):
            if levels.get(name) != LEVEL_L0:
                tools.pop(name, None)
                levels.pop(name, None)
                report.removed_readonly.append(name)
        report.removed_readonly.sort()
        logger.info(
            "apply_policy: MCP_READONLY=1 -> solo L0; eliminadas %d tool(s).",
            len(report.removed_readonly),
        )

    # --- 5. allowlist (intersecada con lo que queda: respeta READONLY) ---
    if allowlist:
        available = set(tools.keys())
        valid, unknown = _validate_allowlist(allowlist, available)
        report.allowlist_unknown = unknown

        # Cada entrada mala se nombra por separado: un WARNING agregado del
        # tipo "1 tool eliminada" no permite ver cuál fue el typo.
        for name in unknown:
            logger.warning(
                "apply_policy: MCP_ALLOWLIST pide %r y esa tool NO existe entre "
                "las %d tool(s) registradas y permitidas. Posible typo en las "
                "mayúsculas/minúsculas, tool no registrada en este build, o "
                "eliminada antes por MCP_READONLY=1 / cuarentena. La entrada "
                "se ignora.",
                name, len(available),
            )
        if unknown and valid:
            logger.warning(
                "apply_policy: MCP_ALLOWLIST con %d entrada(s) desconocida(s) "
                "sobre %d -> se ignoran: %s.",
                len(unknown), len(allowlist), ", ".join(unknown),
            )
        if not valid:
            raise PolicyError(
                f"MCP_ALLOWLIST={','.join(allowlist)} no coincide con NINGUNA "
                f"de las {len(available)} tool(s) disponibles tras cuarentena y "
                f"MCP_READONLY. Entradas desconocidas: "
                f"{', '.join(unknown) or '(ninguna)'}. Un registro de tools "
                f"vacío nunca es intencional: corrige los nombres o quita "
                f"MCP_ALLOWLIST para no filtrar."
            )

        wanted = set(valid)
        for name in list(tools.keys()):
            if name not in wanted:
                tools.pop(name, None)
                levels.pop(name, None)
                report.removed_allowlist.append(name)
        report.removed_allowlist.sort()
        logger.info(
            "apply_policy: MCP_ALLOWLIST=%s -> conservadas %d tool(s), "
            "eliminadas %d.", ",".join(valid), len(tools),
            len(report.removed_allowlist),
        )

    # --- 6. gate L1 sobre lo que sobrevive ---
    for name in sorted(tools.keys()):
        if levels.get(name) == LEVEL_L1:
            if _wrap_l1(tools[name], LEVEL_L1):
                report.wrapped_l1.append(name)
            else:
                report.ungated_l1.append(name)

    # --- 7. registro vacío: nunca es intencional, se dice a gritos ---
    # Con MCP_ALLOWLIST el raise del paso 5 ya lo impide; este aviso cubre el
    # resto de caminos (p. ej. todas las tools en cuarentena sin strict).
    if report.total and not tools:
        logger.warning(
            "apply_policy: la política dejó el registro de tools VACÍO (%d "
            "tool(s) registradas, 0 expuestas). El servidor arrancará sin "
            "ninguna herramienta disponible. Revisa MCP_ALLOWLIST, "
            "MCP_READONLY y el listado de core/constants.py.",
            report.total,
        )
        report.notes.append(
            "Registro de tools vacío tras aplicar la política (0 expuestas)."
        )

    return report
