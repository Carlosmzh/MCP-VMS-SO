"""
tools/processes.py - Gestión de procesos.

Proporciona herramientas para listar, consultar y terminar
procesos en VMs Windows.
"""

import json
import logging
from datetime import datetime

from core.config import get_machine
from core.constants import CRITICAL_PROCESSES_DENYLIST
from core.ps_escape import escape_ps_single_quote
from core.ssh import build_ssh_args, run_process, clean_output
from core.validation import validate_not_empty, require_confirmation

mcp = None

logger = logging.getLogger(__name__)

# PID máximo de Windows (ProcessId es DWORD; 0xFFFFFFFF reservado).
_MAX_WINDOWS_PID = 0xFFFFFFFE

# Comparación case-insensitive del denylist de procesos críticos.
# Se calcula UNA vez a nivel de módulo (nunca por llamada).
_CRITICAL_PROCESSES_CI: frozenset = frozenset(
    str(p).strip().lower() for p in CRITICAL_PROCESSES_DENYLIST
)

CRITICAL_PROCESS_REFUSAL = (
    "'{process}' es un proceso crítico del sistema y está protegido por "
    "política. Matarlo deja la VM inservible o inaccesible (sesión, "
    "defensa o red). Si realmente lo necesitas, usa el acceso directo a la "
    "consola de la VM."
)


def _assert_process_not_critical(process_name: str) -> None:
    """Rechaza procesos críticos del sistema (denylist case-insensitive)."""
    if str(process_name).strip().lower() in _CRITICAL_PROCESSES_CI:
        raise ValueError(
            CRITICAL_PROCESS_REFUSAL.format(process=process_name)
        )


def _validate_pid(pid: int) -> int:
    """Normaliza y valida un PID de Windows (entero 1..0xFFFFFFFE)."""
    try:
        value = int(pid)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise ValueError(
            f"pid inválido: {pid!r}. Debe ser un entero positivo (1-{_MAX_WINDOWS_PID})."
        ) from None
    if value < 1 or value > _MAX_WINDOWS_PID:
        raise ValueError(
            f"pid fuera de rango: {value}. Debe estar entre 1 y {_MAX_WINDOWS_PID}."
        )
    return value


def _parse_matched_processes(lookup: dict) -> list[dict]:
    """
    Convierte la salida de `Get-Process ... | ConvertTo-Json` en lista
    [{'id': int, 'name': str}] (objeto único o array, salida vacía o inválida
    -> lista vacía). No lanza: una salida no interpretable es "sin coincidencias".
    """
    text = str(lookup.get("stdout") or "").strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return []
    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list):
        return []
    matched: list[dict] = []
    for item in parsed:
        if not isinstance(item, dict):
            continue
        raw_id = item.get("Id", item.get("id", item.get("PID")))
        try:
            pid_value = int(raw_id)
        except (TypeError, ValueError):
            continue
        matched.append({
            "id": pid_value,
            "name": str(item.get("ProcessName", item.get("name", ""))),
        })
    return matched


from core.audit import audit_log


def register(mcp_instance):
    """Registra las herramientas de procesos con el servidor MCP."""
    global mcp
    mcp = mcp_instance

    @mcp.tool()
    def list_processes(machine: str) -> str:
        """Lista los procesos activos de la VM."""
        validate_not_empty(machine, "machine")
        data = get_machine(machine)

        command = (
            "Get-Process | "
            "Select-Object Name,Id,CPU,WorkingSet64 | "
            "Sort-Object Name | "
            "ConvertTo-Json -Compress"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("list_processes", machine, "ok" if result["ok"] else "failed")
        return json.dumps(clean_output(result, 30000), ensure_ascii=False, indent=2)

    @mcp.tool()
    def get_process_detail(machine: str, process_name: str) -> str:
        """Obtiene detalle de un proceso por nombre."""
        validate_not_empty(machine, "machine")
        validate_not_empty(process_name, "process_name")
        data = get_machine(machine)

        esc_proc = escape_ps_single_quote(process_name)
        command = (
            f"Get-Process -Name '{esc_proc}' | "
            f"Select-Object Name,Id,StartTime,CPU,WorkingSet64,Threads | "
            f"ConvertTo-Json -Depth 2 -Compress"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        if result["ok"] and result["stdout"].strip():
            try:
                parsed = json.loads(result["stdout"])
                if isinstance(parsed, dict):
                    result["stdout"] = json.dumps([parsed], ensure_ascii=False, indent=2)
            except json.JSONDecodeError:
                pass

        audit_log("get_process_detail", machine, f"process={process_name}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def kill_process(
        machine: str,
        process_name: str,
        pid: int | None = None,
        confirm: bool = False,
    ) -> str:
        """
        Termina un proceso (requiere confirm).

        Con `pid` mata solo ese PID (Stop-Process -Id). Sin `pid` mata TODOS
        los procesos con ese nombre: primero resuelve la lista de PIDs y la
        devuelve en `matched` para que la reporte; después mata por -Id, nunca
        por -Name (mataba también los servicios que comparten nombre).
        """
        require_confirmation(confirm, "kill_process")
        validate_not_empty(machine, "machine")
        validate_not_empty(process_name, "process_name")
        _assert_process_not_critical(process_name)
        data = get_machine(machine)

        esc_proc = escape_ps_single_quote(process_name)
        kill_tail = (
            "if ($?) { Write-Output 'PROCESS_KILLED_OK' } "
            "else { Write-Output 'KILL_FAILED' }"
        )

        # Camino A: PID explícito -> matar solo ese proceso.
        if pid is not None:
            target_pid = _validate_pid(pid)
            command = f"Stop-Process -Id {target_pid} -Force; {kill_tail}"
            result = run_process(
                build_ssh_args(data["ssh_host"], command),
                timeout=30,
            )
            audit_log(
                "kill_process",
                machine,
                f"killed_pid={target_pid} process={process_name}",
            )
            out = clean_output(result)
            out["killed_by"] = "pid"
            out["matched"] = [{"id": target_pid, "name": process_name}]
            return json.dumps(out, ensure_ascii=False, indent=2)

        # Camino B: sin PID -> resolver antes, mostrar y matar por -Id.
        lookup_command = (
            f"Get-Process -Name '{esc_proc}' -ErrorAction SilentlyContinue | "
            f"Select-Object Id,ProcessName | ConvertTo-Json -Compress"
        )
        lookup = run_process(
            build_ssh_args(data["ssh_host"], lookup_command),
            timeout=30,
        )
        matched = _parse_matched_processes(lookup)

        if not lookup["ok"]:
            audit_log(
                "kill_process",
                machine,
                f"lookup_failed process={process_name} (no se mata nada)",
            )
            out = clean_output(lookup)
            out["matched"] = matched
            out["killed"] = False
            out["warning"] = (
                f"No se pudo resolver el PID de {process_name!r} en la VM: "
                "no se ha terminado ningún proceso. Revisa el error y reintenta."
            )
            return json.dumps(out, ensure_ascii=False, indent=2)

        if not matched:
            audit_log("kill_process", machine, f"no_match process={process_name}")
            return json.dumps(
                {
                    "ok": True,
                    "stdout": "",
                    "stderr": "",
                    "matched": [],
                    "killed": False,
                    "warning": (
                        f"No hay ningún proceso llamado {process_name!r} en la VM. "
                        "Nada que terminar."
                    ),
                },
                ensure_ascii=False,
                indent=2,
            )

        pid_list = ",".join(str(item["id"]) for item in matched)
        command = f"Stop-Process -Id {pid_list} -Force; {kill_tail}"

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log(
            "kill_process",
            machine,
            f"killed_ids={pid_list} process={process_name} (n={len(matched)})",
        )
        out = clean_output(result)
        out["killed_by"] = "name_resolved_to_pids"
        out["matched"] = matched
        out["killed_count"] = len(matched)
        return json.dumps(out, ensure_ascii=False, indent=2)
