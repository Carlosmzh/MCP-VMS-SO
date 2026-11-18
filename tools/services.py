"""
tools/services.py - Gestión de servicios.

Proporciona herramientas para listar, consultar, iniciar, detener
y reiniciar servicios en VMs Windows.
"""

import json
import logging
from datetime import datetime

from core.config import get_machine
from core.constants import CRITICAL_SERVICES_DENYLIST
from core.ps_escape import escape_ps_single_quote
from core.ssh import build_ssh_args, run_process, clean_output
from core.validation import validate_not_empty, require_confirmation

mcp = None

logger = logging.getLogger(__name__)

# Comparación case-insensitive del denylist de servicios críticos.
# Se calcula UNA vez a nivel de módulo (nunca por llamada).
_CRITICAL_SERVICES_CI: frozenset = frozenset(
    str(s).strip().lower() for s in CRITICAL_SERVICES_DENYLIST
)

CRITICAL_SERVICE_REFUSAL = (
    "'{service}' es un servicio crítico del sistema y está protegido por "
    "política. Detenerlo o reiniciarlo degradaría la seguridad o la "
    "estabilidad de la VM. Si realmente lo necesitas, usa el acceso directo "
    "a la consola de la VM."
)


def _assert_service_not_critical(service: str) -> None:
    """Rechaza servicios críticos del sistema (denylist case-insensitive)."""
    if str(service).strip().lower() in _CRITICAL_SERVICES_CI:
        raise ValueError(CRITICAL_SERVICE_REFUSAL.format(service=service))


from core.audit import audit_log


def register(mcp_instance):
    """Registra las herramientas de servicios con el servidor MCP."""
    global mcp
    mcp = mcp_instance

    @mcp.tool()
    def list_services(machine: str) -> str:
        """Lista los servicios de la VM con su estado y tipo de inicio."""
        validate_not_empty(machine, "machine")
        data = get_machine(machine)

        command = (
            "Get-Service | "
            "Select-Object Name,DisplayName,Status,StartType | "
            "Sort-Object Name | "
            "ConvertTo-Json -Compress"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("list_services", machine, "ok" if result["ok"] else "failed")
        return json.dumps(clean_output(result, 30000), ensure_ascii=False, indent=2)

    @mcp.tool()
    def get_service_status(machine: str, service: str) -> str:
        """Obtiene el estado de un servicio específico."""
        validate_not_empty(machine, "machine")
        validate_not_empty(service, "service")
        data = get_machine(machine)

        esc_svc = escape_ps_single_quote(service)
        command = (
            f"Get-Service -Name '{esc_svc}' | "
            f"Select-Object Name,DisplayName,Status,StartType,ServiceType | "
            f"ConvertTo-Json -Compress"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("get_service_status", machine, f"service={service}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def start_service(machine: str, service: str, confirm: bool = False) -> str:
        """Inicia un servicio detenido (requiere confirm)."""
        require_confirmation(confirm, "start_service")
        validate_not_empty(machine, "machine")
        validate_not_empty(service, "service")
        _assert_service_not_critical(service)
        data = get_machine(machine)

        esc_svc = escape_ps_single_quote(service)
        command = (
            f"Start-Service -Name '{esc_svc}'; "
            f"if ($?) {{ Write-Output 'SERVICE_STARTED_OK' }} else {{ Write-Output 'START_FAILED' }}"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("start_service", machine, f"service={service}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def stop_service(machine: str, service: str, confirm: bool = False) -> str:
        """Detiene un servicio en ejecución."""
        require_confirmation(confirm, "stop_service")
        validate_not_empty(machine, "machine")
        validate_not_empty(service, "service")
        _assert_service_not_critical(service)
        data = get_machine(machine)

        esc_svc = escape_ps_single_quote(service)
        command = (
            f"Stop-Service -Name '{esc_svc}' -Force; "
            f"if ($?) {{ Write-Output 'SERVICE_STOPPED_OK' }} else {{ Write-Output 'STOP_FAILED' }}"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("stop_service", machine, f"service={service}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def restart_service(machine: str, service: str, confirm: bool = False) -> str:
        """Reinicia un servicio (requiere confirm)."""
        require_confirmation(confirm, "restart_service")
        validate_not_empty(machine, "machine")
        validate_not_empty(service, "service")
        _assert_service_not_critical(service)
        data = get_machine(machine)

        esc_svc = escape_ps_single_quote(service)
        command = (
            f"Restart-Service -Name '{esc_svc}' -Force; "
            f"if ($?) {{ Write-Output 'SERVICE_RESTARTED_OK' }} else {{ Write-Output 'RESTART_FAILED' }}"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=45,
        )

        audit_log("restart_service", machine, f"service={service}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)
