"""
tools/linux/processes.py - Gestión de procesos Linux.

Usa ps, pgrep y kill. Nunca usa sudo con prompt (solo kill directo) ni pkill:
los nombres se resuelven a PIDs con pgrep ANTES de matar, y se mata por PID.
"""

import json
import logging
import shlex
from datetime import datetime

from core.config import get_machine
from core.constants import CRITICAL_PROCESSES_LINUX_DENYLIST
from core.ssh import build_ssh_args, run_process, clean_output
from core.validation import validate_not_empty, require_confirmation

mcp = None

logger = logging.getLogger(__name__)

# PID máximo en Linux (pid_max por defecto = 4194304 = 2^22).
_MAX_LINUX_PID = 4194304

# Comparación case-insensitive del denylist de procesos críticos.
# Se calcula UNA vez a nivel de módulo (nunca por llamada).
# Fuente: la lista LINUX, no la de Windows (los nombres de Windows no existen
# aquí y no protegerían nada).
_CRITICAL_PROCESSES_CI: frozenset = frozenset(
    str(p).strip().lower() for p in CRITICAL_PROCESSES_LINUX_DENYLIST
)

CRITICAL_PROCESS_REFUSAL = (
    "'{process}' es un proceso crítico del sistema y está protegido por "
    "política. Matarlo deja la VM inservible o inaccesible (sesión, "
    "defensa o red). Si realmente lo necesitas, usa el acceso directo a la "
    "consola de la VM."
)


def _assert_process_not_critical(process_name: str) -> None:
    """
    Rechaza procesos críticos del sistema (denylist case-insensitive).

    Se evalúa ANTES de cualquier interpretación del argumento como PID: el
    denylist incluye "1", de modo que process_name="1" se rechaza por nombre
    en vez de llegar a la rama `process_name.isdigit()` que lo trataría como
    el PID 1 y mataría el init de la VM.
    """
    if str(process_name).strip().lower() in _CRITICAL_PROCESSES_CI:
        raise ValueError(
            CRITICAL_PROCESS_REFUSAL.format(process=process_name)
        )


def _validate_pid(pid: int) -> int:
    """Normaliza y valida un PID de Linux (entero 1..4194304)."""
    try:
        value = int(pid)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise ValueError(
            f"pid inválido: {pid!r}. Debe ser un entero positivo (1-{_MAX_LINUX_PID})."
        ) from None
    if value < 1 or value > _MAX_LINUX_PID:
        raise ValueError(
            f"pid fuera de rango: {value}. Debe estar entre 1 y {_MAX_LINUX_PID}."
        )
    return value


def _parse_matched_pids(lookup: dict) -> list[dict]:
    """
    Convierte la salida de `pgrep` (PIDs uno por línea) en lista
    [{'id': int, 'name': str}] (salida vacía o no interpretable -> lista
    vacía). No lanza: una salida ilegible es "sin coincidencias", que es el
    caso fail-safe (no se mata nada).
    """
    matched: list[dict] = []
    for line in str(lookup.get("stdout") or "").splitlines():
        token = line.strip()
        if not token:
            continue
        try:
            pid_value = int(token)
        except ValueError:
            continue
        try:
            pid_value = _validate_pid(pid_value)
        except ValueError:
            continue
        matched.append({"id": pid_value, "name": ""})
    return matched


from core.audit import audit_log


def register(mcp_instance):
    """Registra las herramientas Linux de procesos con el servidor MCP."""
    global mcp
    mcp = mcp_instance

    @mcp.tool()
    def list_processes_linux(machine: str) -> str:
        """Lista los procesos activos de la VM Linux (ps aux)."""
        validate_not_empty(machine, "machine")
        data = get_machine(machine)

        command = "ps aux --sort=-%cpu | head -n 200"

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("list_processes_linux", machine, "ok" if result["ok"] else "failed")
        return json.dumps(clean_output(result, 30000), ensure_ascii=False, indent=2)

    @mcp.tool()
    def get_process_detail_linux(machine: str, process_name: str) -> str:
        """Obtiene el detalle de un proceso Linux por nombre o PID."""
        validate_not_empty(machine, "machine")
        validate_not_empty(process_name, "process_name")
        data = get_machine(machine)

        q_proc = shlex.quote(process_name)
        if process_name.isdigit():
            command = f"ps -p {q_proc} -f -o pid,ppid,user,pcpu,pmem,etime,cmd"
        else:
            command = f"ps -C {q_proc} -f -o pid,ppid,user,pcpu,pmem,etime,cmd || pgrep -a -f {q_proc}"

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("get_process_detail_linux", machine, f"process={process_name}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def kill_process_linux(
        machine: str,
        process_name: str,
        pid: int | None = None,
        confirm: bool = False,
    ) -> str:
        """
        Termina un proceso Linux (requiere confirm).

        Con `pid` mata solo ese PID (kill -TERM). Sin `pid` resuelve PRIMERO
        el nombre a una lista de PIDs con `pgrep` y la devuelve en `matched`
        para que la reporte; después mata por PID, nunca con `pkill -f`
        directo (pkill -f casa por SUBSTRING en toda la línea de órdenes, así
        que `python` mataba todos los python de la VM). Si la resolución por
        SSH falla o no encuentra nada, no se mata ningún proceso.
        """
        require_confirmation(confirm, "kill_process_linux")
        validate_not_empty(machine, "machine")
        validate_not_empty(process_name, "process_name")
        _assert_process_not_critical(process_name)
        data = get_machine(machine)

        q_proc = shlex.quote(process_name)
        kill_tail = "if [ $? -eq 0 ]; then echo 'PROCESS_KILLED_OK'; else echo 'KILL_FAILED'; fi"

        # Camino A: PID explícito -> matar solo ese proceso.
        if pid is not None:
            target_pid = _validate_pid(pid)
            command = f"kill -TERM {target_pid}; {kill_tail}"
            result = run_process(
                build_ssh_args(data["ssh_host"], command),
                timeout=30,
            )
            audit_log(
                "kill_process_linux",
                machine,
                f"killed_pid={target_pid} process={process_name}",
            )
            out = clean_output(result)
            out["killed_by"] = "pid"
            out["matched"] = [{"id": target_pid, "name": process_name}]
            return json.dumps(out, ensure_ascii=False, indent=2)

        # Camino B: sin PID -> resolver antes, mostrar y matar por PID.
        # `pgrep -f` (línea de órdenes) primero; si no casa, `pgrep <nombre>`
        # (nombre de proceso exacto). Nunca `pkill`. El `|| true` es para que
        # "no hay coincidencias" (pgrep sale 1) NO se confunda con un fallo de
        # SSH: así el caso vacío se reporta como tal y no como lookup_failed.
        # OJO: `pgrep -f` sigue casando por SUBSTRING en la línea de órdenes;
        # por eso el resultado se devuelve en `matched` para revisión humana.
        lookup_command = (
            f"(pgrep -f {q_proc} || pgrep {q_proc} || true)"
        )
        lookup = run_process(
            build_ssh_args(data["ssh_host"], lookup_command),
            timeout=30,
        )
        matched = _parse_matched_pids(lookup)

        if not lookup["ok"]:
            audit_log(
                "kill_process_linux",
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
            audit_log("kill_process_linux", machine, f"no_match process={process_name}")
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

        # PIDs ya validados como enteros: se interpolan SIN shlex.quote
        # (nunca como cadena de usuario) para no poder inyectar argumentos.
        pid_list = " ".join(str(item["id"]) for item in matched)
        command = f"kill -TERM {pid_list}; {kill_tail}"

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log(
            "kill_process_linux",
            machine,
            f"killed_ids={pid_list} process={process_name} (n={len(matched)})",
        )
        out = clean_output(result)
        out["killed_by"] = "name_resolved_to_pids"
        out["matched"] = matched
        out["killed_count"] = len(matched)
        return json.dumps(out, ensure_ascii=False, indent=2)
