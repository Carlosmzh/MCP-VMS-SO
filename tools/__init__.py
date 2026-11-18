"""
tools - Paquete de herramientas MCP.

Cada módulo contiene herramientas para una categoría específica.
Todos los módulos exponen una función register(mcp_instance) que
registra las herramientas con el servidor MCP.

Al final de `register_all_tools()` se aplica la política de seguridad
(core/policy.apply_policy): clasifica cada tool registrada en L0/L1/L2,
pone en cuarentena las no declaradas y aplica el gate confirm=true a L1.
"""

import logging

from .connectivity import register as register_connectivity
from .users import register as register_users
from .network import register as register_network
from .network_safe import register as register_network_safe
from .services import register as register_services
from .processes import register as register_processes
from .system import register as register_system
from .logs import register as register_logs
from .files import register as register_files
from .security import register as register_security
from .scheduled_tasks import register as register_scheduled_tasks
from .advanced import register as register_advanced
from .windows import (
    register_ad_forest,
    register_ad_org,
    register_dns,
    register_fileserver,
    register_audit_gpo,
)
from .linux import register_linux_tools
from .workflows import register_workflows

logger = logging.getLogger("tools")


def register_all_tools(mcp_instance):
    """
    Registra todas las herramientas con el servidor MCP y aplica la política
    de seguridad (L0/L1/L2) al registro resultante.

    Args:
        mcp_instance: Instancia del servidor MCP (FastMCP).

    Returns:
        core.policy.PolicyReport: reporte de la política aplicada.
    """
    register_connectivity(mcp_instance)
    register_users(mcp_instance)
    register_network(mcp_instance)
    register_network_safe(mcp_instance)
    register_services(mcp_instance)
    register_processes(mcp_instance)
    register_system(mcp_instance)
    register_logs(mcp_instance)
    register_files(mcp_instance)
    register_security(mcp_instance)
    register_scheduled_tasks(mcp_instance)
    register_advanced(mcp_instance)
    # Fase 2 Windows Server: bosque/org/DNS/file server/auditoría.
    register_ad_forest(mcp_instance)
    register_ad_org(mcp_instance)
    register_dns(mcp_instance)
    register_fileserver(mcp_instance)
    register_audit_gpo(mcp_instance)
    # Herramientas Linux con sufijo _linux (sin colisión con Windows).
    register_linux_tools(mcp_instance)
    # Fase 5 workflows compuestos idempotentes (provision/health/share/evidence).
    register_workflows(mcp_instance)
    # Fase 3: la taxonomía de core/constants.py deja de ser decorativa.
    # Clasifica L0/L1/L2, pone en cuarentena lo no declarado y envuelve L1.
    from core.policy import apply_policy

    policy_report = apply_policy(mcp_instance)
    logger.info("Política de seguridad aplicada:\n%s", policy_report.summary())
    return policy_report
