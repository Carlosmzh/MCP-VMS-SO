"""
tools/advanced.py - Ejecución avanzada de comandos.

Proporciona herramientas para ejecutar comandos arbitrarios
y scripts PowerShell en VMs remotas.
"""

import base64
import hashlib
import json
import logging
from datetime import datetime

from core.config import get_machine, SSH_TIMEOUT_DEFAULT
from core.ssh import build_ssh_args, run_process, clean_output
from core.validation import validate_not_empty, validate_timeout, require_confirmation

mcp = None

logger = logging.getLogger(__name__)


from core.audit import audit_log, sanitize_text


# Longitud máxima de la primera línea de script que se anexa al log de auditoría.
_AUDIT_FIRST_LINE_MAX = 120


def _script_fingerprint(script: str) -> str:
    """
    Resumen auditable de un script PowerShell: hash + longitud + 1ª línea.

    DECISIÓN (Fase 5): `run_powershell_script` es la herramienta de mayor radio
    de explosión del proyecto (PowerShell arbitrario vía `Invoke-Expression`,
    con un único booleano `confirm`). Registrar solo `len` hace la auditoría
    inútil; registrar el script completo filtraría secretos. El punto medio es
    un hash SHA-256 (identifica el script exacto sin revelarlo), su longitud y
    la PRIMERA LÍNEA truncada, que es donde un autor pone casi siempre el
    encabezado/comentario y es lo que hace legible la traza.

    La primera línea pasa SIEMPRE por `sanitize_text` antes de loguearse, de
    modo que una credencial incrustada en ella no llega al log.
    """
    digest = hashlib.sha256(script.encode("utf-8", "replace")).hexdigest()[:12]
    lines = script.splitlines()
    first_line = sanitize_text(lines[0][:_AUDIT_FIRST_LINE_MAX]) if lines else ""
    return f"script_sha256={digest} script_len={len(script)} first_line={first_line}"


def register(mcp_instance):
    """Registra las herramientas de ejecución avanzada con el servidor MCP."""
    global mcp
    mcp = mcp_instance

    @mcp.tool()
    def run_command(
        machine: str,
        command: str,
        timeout_seconds: int = SSH_TIMEOUT_DEFAULT,
        confirm: bool = False,
    ) -> str:
        """
        Ejecuta un comando remoto por SSH.

        Esta herramienta otorga control administrativo sobre la VM.
        Debe usarse solo contra máquinas de laboratorio autorizadas.
        Requiere confirm=true para ejecutarse.

        Auditoría: el log registra ÚNICAMENTE `cmd_sha256` (prefijo SHA-256 del
        comando) y su longitud, nunca el texto del comando, porque podría
        contener secretos en claro.
        """
        require_confirmation(confirm, "run_command")
        validate_not_empty(machine, "machine")
        validate_not_empty(command, "command")
        validate_timeout(timeout_seconds)
        data = get_machine(machine)

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=timeout_seconds,
        )

        result["machine"] = machine
        result["os"] = data.get("os", "unknown")

        digest = hashlib.sha256(command.encode("utf-8", "replace")).hexdigest()[:12]
        audit_log("run_command", machine, f"cmd_sha256={digest} len={len(command)}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def run_powershell_script(
        machine: str,
        script: str,
        timeout_seconds: int = SSH_TIMEOUT_DEFAULT,
        confirm: bool = False,
    ) -> str:
        """
        Ejecuta un script PowerShell multilinea en la VM.
        El script se codifica en base64 para evitar problemas de comillas.
        Requiere confirm=true para ejecutarse.

        Auditoría: se registran SHA-256 (prefijo), longitud y la PRIMERA línea
        del script truncada a 120 caracteres, pasando esa línea por el redactor
        de secretos. Ver `_script_fingerprint` para la justificación.
        """
        require_confirmation(confirm, "run_powershell_script")
        validate_not_empty(machine, "machine")
        validate_not_empty(script, "script")
        validate_timeout(timeout_seconds)
        data = get_machine(machine)

        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")

        command = (
            f"$b64='{encoded}'; "
            f"$bytes=[Convert]::FromBase64String($b64); "
            f"$code=[Text.Encoding]::Unicode.GetString($bytes); "
            f"Invoke-Expression $code"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=timeout_seconds,
        )

        result["machine"] = machine
        result["os"] = data.get("os", "unknown")

        audit_log("run_powershell_script", machine, _script_fingerprint(script))
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)
