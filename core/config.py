"""
core/config.py - Configuración centralizada del MCP.

Carga machines.json, define constantes y proporciona utilidades de configuración.
"""

import ipaddress
import json
import logging
import platform
import socket
import time
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)


# =============================================================================
# RUTAS BASE
# =============================================================================

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
LOG_DIR = BASE_DIR / "logs"
MACHINES_FILE = CONFIG_DIR / "machines.json"

# Asegurar que los directorios existen
LOG_DIR.mkdir(parents=True, exist_ok=True)
CONFIG_DIR.mkdir(parents=True, exist_ok=True)


# =============================================================================
# DETECCIÓN DE PLATAFORMA
# =============================================================================

HOST_OS = platform.system()  # "Windows", "Linux", "Darwin"
IS_WINDOWS = HOST_OS == "Windows"
IS_LINUX = HOST_OS == "Linux"


# =============================================================================
# TIMEOUTS
# =============================================================================

SSH_TIMEOUT_DEFAULT = 60
SSH_CONNECT_TIMEOUT = 10
SSH_MAX_TIMEOUT = 600
SSH_TEST_TIMEOUT = 20
SSH_PING_TIMEOUT = 10
SCP_TIMEOUT = 120


# =============================================================================
# LÍMITES DE SALIDA
# =============================================================================

MAX_OUTPUT_CHARS = 10000
MAX_LOG_CHARS = 30000
MAX_EVENT_LOG_CHARS = 50000
MAX_EVENT_LOG_LINES = 1000


# =============================================================================
# HERRAMIENTAS DESTRUCTIVAS (Fase 1: viven en core/constants.py)
# =============================================================================

# Re-export para compatibilidad Fase 0 (core/validation.py y tests).
from .constants import DESTRUCTIVE_TOOLS  # noqa: F401
from .constants import (  # noqa: F401
    FORBIDDEN_HOST_LITERALS,
    REFUSAL_SELF_HOST,
)


# =============================================================================
# PREVENCIÓN DE SELF-HOST (Fase 1)
# =============================================================================

# Caché corta de resolución DNS. Sin ella, get_machine() (que se llama en cada
# tool) pagaría el fallo de resolución de los alias de ~/.ssh/config: en Windows
# un getaddrinfo negativo tarda ~2,7 s. TTL corto para no cachear para siempre
# un fallo de DNS transitorio.
_RESOLVE_CACHE_TTL = 30.0
_RESOLVE_CACHE: dict[str, tuple[float, frozenset[str] | None]] = {}


def _resolve_host(host: str) -> frozenset[str] | None:
    """
    Direcciones (en minúsculas) a las que resuelve `host`, o None si no resuelve.

    None significa "no verificable por DNS" (alias de ~/.ssh/config, DNS caído),
    NO "es seguro": quien decide es _assert_not_self_host.
    """
    now = time.monotonic()
    cached = _RESOLVE_CACHE.get(host)
    if cached is not None and now - cached[0] < _RESOLVE_CACHE_TTL:
        return cached[1]

    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, OSError):
        resolved: frozenset[str] | None = None
    else:
        found: set[str] = set()
        for info in infos:
            try:
                address = info[4][0]
            except (IndexError, TypeError):  # pragma: no cover - forma inesperada
                continue
            if isinstance(address, str) and address:
                found.add(address.lower())
        resolved = frozenset(found)

    if len(_RESOLVE_CACHE) >= 256:  # cota dura: config no crece sin límite
        _RESOLVE_CACHE.clear()
    _RESOLVE_CACHE[host] = (now, resolved)
    return resolved


def _local_addresses() -> set[str]:
    """Direcciones IP y nombres que pertenecen a esta máquina."""
    local: set[str] = {"127.0.0.1", "::1", "0.0.0.0", "::"}

    try:
        hostname = socket.gethostname()
    except OSError:  # pragma: no cover - depende del SO
        logger.debug("socket.gethostname() falló; solo se usarán literales loopback.")
        return local
    if not hostname:
        return local
    local.add(hostname.lower())

    # FQDN: en Windows/Unix puede diferir del nombre corto.
    try:
        fqdn = socket.getfqdn()
    except OSError:  # pragma: no cover
        fqdn = ""
    if fqdn:
        local.add(fqdn.lower())

    # Todas las direcciones a las que el nombre de esta máquina apunta.
    try:
        infos = socket.getaddrinfo(hostname, None)
    except (socket.gaierror, OSError):
        logger.debug("getaddrinfo(%r) falló; se usan solo las direcciones conocidas.", hostname)
        return local
    for info in infos:
        try:
            address = info[4][0]
        except (IndexError, TypeError):  # pragma: no cover - forma inesperada
            continue
        if isinstance(address, str) and address:
            local.add(address.lower())
    return local


def _assert_not_self_host(data: dict[str, Any], machine: str) -> None:
    """Rechaza objetivos que apuntan a la máquina host (loopback / IP local)."""
    if not isinstance(data, dict):
        raise ValueError(
            f"Máquina '{machine}': la entrada de machines.json debe ser un objeto, "
            f"recibido {type(data).__name__}."
        )

    host = str(data.get("ssh_host") or "").strip()
    if not host:
        raise ValueError(
            f"Máquina '{machine}': falta la clave 'ssh_host' en "
            f"{MACHINES_FILE.name} (o está vacía)."
        )

    # 1) Un host que empieza por '-' lo consume ssh como OPCIÓN, no como destino
    #    (p. ej. -oProxyCommand=... convierte la config en ejecución de código).
    if host.startswith("-"):
        raise ValueError(
            f"Máquina '{machine}': ssh_host inválido {host!r}. Un destino que empieza "
            "por '-' es interpretado como una opción de ssh (por ejemplo "
            "'-oProxyCommand=...'), no como un host."
        )

    # 2) Literales prohibidos (comparación case-insensitive).
    if host.lower() in FORBIDDEN_HOST_LITERALS:
        raise ValueError(REFUSAL_SELF_HOST.format(host=host))

    # 3) Rango loopback 127.0.0.0/8 y "sin dirección": 127.0.0.2, 127.1.1.1, etc.
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        parsed = None
    if parsed is not None and (parsed.is_loopback or parsed.is_unspecified):
        raise ValueError(REFUSAL_SELF_HOST.format(host=host))

    # 4) Resoluble por DNS: comparamos contra las direcciones de esta máquina.
    #    Un fallo de resolución NO es un rechazo: los alias de ~/.ssh/config no
    #    resuelven por DNS y rechazarlos rompería la configuración del usuario.
    resolved = _resolve_host(host)
    if resolved is None:
        logger.debug(
            "ssh_host %r de la máquina %r no resuelve por DNS (posible alias de "
            "~/.ssh/config); no se puede comprobar contra las IPs del host.",
            host,
            machine,
        )
    else:
        clash = resolved & _local_addresses()
        if clash:
            logger.debug(
                "ssh_host %r de la máquina %r coincide con la máquina host en %s",
                host,
                machine,
                ", ".join(sorted(clash)),
            )
            raise ValueError(REFUSAL_SELF_HOST.format(host=host))

    # 5) is_target_vm ausente: solo aviso, nunca error (compatibilidad con
    #    machines.json existentes que no declaran la clave).
    if data.get("is_target_vm") is not True:
        logger.warning(
            "Máquina %r: ssh_host %r no declara \"is_target_vm\": true. Si %r es la "
            "máquina que ejecuta este MCP, las herramientas remotas se convertirán "
            "en ejecución de comandos sobre tu propio equipo. Añade "
            "\"is_target_vm\": true a su entrada en config/machines.json para "
            "silenciar este aviso.",
            machine,
            host,
            host,
        )


# =============================================================================
# CARGA DE CONFIGURACIÓN
# =============================================================================

def load_machines_config() -> dict[str, Any]:
    """Carga y valida el archivo machines.json."""
    if not MACHINES_FILE.exists():
        raise FileNotFoundError(
            f"Archivo de configuración no encontrado: {MACHINES_FILE}"
        )
    try:
        with MACHINES_FILE.open("r", encoding="utf-8") as f:
            raw = json.load(f)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"{MACHINES_FILE} no contiene JSON válido: {exc}"
        ) from exc
    except OSError as exc:
        raise ValueError(
            f"No se pudo leer {MACHINES_FILE}: {exc}"
        ) from exc

    logger.debug("Configuración de máquinas cargada desde %s", MACHINES_FILE)

    if not isinstance(raw, dict):
        raise ValueError(
            f"{MACHINES_FILE}: la raíz debe ser un objeto JSON con la clave "
            f"'machines', encontrado {type(raw).__name__}."
        )

    machines = raw.get("machines")
    if not isinstance(machines, dict):
        raise ValueError(
            f"{MACHINES_FILE}: falta la clave 'machines' o no es un objeto JSON "
            f"(encontrado {type(machines).__name__})."
        )

    for name, entry in machines.items():
        if not isinstance(entry, dict):
            raise ValueError(
                f"{MACHINES_FILE}: la máquina '{name}' debe ser un objeto JSON, "
                f"encontrado {type(entry).__name__}."
            )
        host = entry.get("ssh_host")
        if not isinstance(host, str) or not host.strip():
            raise ValueError(
                f"{MACHINES_FILE}: la máquina '{name}' no tiene un 'ssh_host' "
                f"válido (cadena no vacía); encontrado {host!r}."
            )

    return raw


def get_machines() -> dict[str, Any]:
    """Obtiene el diccionario de máquinas configuradas."""
    config = load_machines_config()
    machines = config.get("machines", {})
    if not isinstance(machines, dict) or not machines:
        raise RuntimeError("No hay máquinas configuradas en machines.json")
    return machines


def get_machine(machine: str) -> dict[str, Any]:
    """Obtiene la configuración de una máquina específica."""
    machines = get_machines()
    if machine not in machines:
        available = ", ".join(sorted(machines.keys()))
        raise ValueError(
            f"Máquina desconocida: {machine}. Disponibles: {available}"
        )
    data = machines[machine]
    _assert_not_self_host(data, machine)
    return data
