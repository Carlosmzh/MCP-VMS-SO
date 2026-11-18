"""
virtualbox-ssh-mcp: Servidor MCP para administración de VMs Windows via SSH.

Este servidor permite a OpenCode (o cualquier cliente MCP) administrar
VMs Windows ejecutando comandos PowerShell/SSH remotos de forma segura.

Arquitectura:
    OpenCode → MCP stdio → ssh.exe/scp.exe → VM remota

Uso:
    python server.py
"""

import logging
import platform
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

# =============================================================================
# CONFIGURACIÓN DE LOGGING
# =============================================================================

LOG_DIR = Path(__file__).resolve().parent / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = LOG_DIR / "mcp.log"

logging.basicConfig(
    level=logging.INFO,
    handlers=[
        RotatingFileHandler(
            LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8"
        ),
        logging.StreamHandler(sys.stderr),
    ],
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)

logger = logging.getLogger("virtualbox-ssh-mcp")

# =============================================================================
# IMPORTACIÓN DE COMPONENTES CORE
# =============================================================================

# Asegurar que el directorio del proyecto está en sys.path
PROJECT_DIR = Path(__file__).resolve().parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

from core.config import BASE_DIR, MACHINES_FILE, HOST_OS

# =============================================================================
# CREACIÓN DEL SERVIDOR MCP
# =============================================================================

try:
    from fastmcp import FastMCP
except ImportError as e:
    logger.error(
        "No se pudo importar FastMCP (%s). Ejecuta: pip install -r requirements.txt",
        e,
    )
    sys.exit(1)

SAFETY_INSTRUCTIONS = (
    "REGLA DE ORO: este MCP administra VMs de laboratorio. NUNCA lo apuntes a "
    "la maquina que ejecuta el MCP (localhost, 127.0.0.1, ::1, 0.0.0.0 ni "
    "ninguna IP local): esas son rechazadas por politica de seguridad. "
    "Usa solo alias/IP de VMs declarados en config/machines.json.\n\n"
    "Herramientas clasificadas en tres niveles:\n"
    "- L0 (solo lectura, se pueden llamar sin confirmacion).\n"
    "- L1 (destructivas): exigen confirm=true. NUNCA las llames sin "
    "confirm=true: sin ese parametro el servidor las rechaza.\n"
    "- L2 (irreversibles o con riesgo de cortar la conexion SSH): exigen "
    "doble confirmacion, ademas de confirm=true hacen falta acknowledge=true, "
    "ack_text EXACTA (SE-QUE-ES-IRREVERSIBLE, SE-QUE-PUEDO-PERDER-SSH o "
    "SE-QUE-INSTALA-ROLES segun la tool) y el eco exacto del objetivo "
    "(por ejemplo el dominio o la IP nueva).\n\n"
    "ANTES de cualquier herramienta L2: pide al usuario un snapshot de "
    "VirtualBox de la VM y confirma que tiene la consola abierta. Un cambio de "
    "IP, de DNS o un apply de netplan puede dejar la VM inalcanzable por SSH "
    "y sin DNS.\n\n"
    "Si una herramienta devuelve un bloque con dry_run=true (o un warning de "
    "confirmacion incompleta), NO la reintentes a ciegas: lee el dry_run, "
    "muestraselo al usuario, pide las confirmaciones que falten y solo entonces "
    "repite la llamada con los frenos completos.\n\n"
    "Prefiere siempre las herramientas de lectura (L0) antes de mutar, y "
    "verifica el resultado despues (test_ssh, get_system_info, "
    "check_domain_health)."
)

mcp = FastMCP(
    name="virtualbox-ssh-mcp",
    instructions=(
        "MCP local para administrar VMs Windows/Linux mediante SSH. "
        "Permite gestionar usuarios, red, servicios, procesos, archivos, "
        "seguridad, tareas programadas, Active Directory, DNS, shares SMB/Samba "
        "y ejecucion remota de comandos. "
        "OBLIGATORIO antes de usarla: " + SAFETY_INSTRUCTIONS
    ),
)

# =============================================================================
# REGISTRO DE HERRAMIENTAS
# =============================================================================

from tools import register_all_tools

logger.info("Registrando herramientas MCP...")
policy_report = register_all_tools(mcp)
logger.info("Herramientas registradas correctamente.")

# =============================================================================
# PUNTO DE ENTRADA
# =============================================================================

if __name__ == "__main__":
    logger.info("=" * 60)
    logger.info("Iniciando virtualbox-ssh-mcp...")
    logger.info("Host OS: %s", platform.platform())
    logger.info("Python: %s", sys.version)
    logger.info("Config: %s", MACHINES_FILE)
    logger.info("Logs: %s", LOG_FILE)
    # Fase 3: la política aplicada a las tools (L0/L1/L2, cuarentena,
    # modo read-only, allowlist) queda en el log de arranque.
    logger.info(
        "Política: %d tool(s) registradas | L0=%d L1=%d L2=%d | cuarentena=%d "
        "| read-only=%s | allowlist=%s | expuestas=%d",
        policy_report.total,
        policy_report.by_level.get("L0", 0),
        policy_report.by_level.get("L1", 0),
        policy_report.by_level.get("L2", 0),
        len(policy_report.quarantined),
        policy_report.readonly_mode,
        ",".join(policy_report.allowlist) or "(ninguna)",
        policy_report.exposed,
    )
    if policy_report.quarantined:
        logger.warning(
            "Herramientas en cuarentena (no declaradas en core/constants.py): %s",
            ", ".join(policy_report.quarantined),
        )
    if policy_report.ungated_l1:
        logger.warning(
            "Herramientas L1 declaradas SIN parametro 'confirm' (siguen sin "
            "gate propio): %s",
            ", ".join(policy_report.ungated_l1),
        )
    logger.info("=" * 60)

    try:
        mcp.run()
    except KeyboardInterrupt:
        logger.info("Servidor detenido por el usuario.")
    except Exception as exc:
        logger.exception("Error fatal en el servidor: %s", exc)
        sys.exit(1)
