"""
core/config.py - Configuración centralizada del MCP.

Carga machines.json, define constantes y proporciona utilidades de configuración.
"""

import ipaddress
import json
import logging
import platform
import re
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
# VIRTUALBOX (Fase 1/4A) - defaults §15
# =============================================================================
# Los valores de rango (min/max) se validan en las tools; aquí viven los
# defaults compartidos para no duplicarlos en cada módulo.
VBOX_LIST_TIMEOUT = 30
VBOX_LIST_TIMEOUT_MIN = 10
VBOX_LIST_TIMEOUT_MAX = 120
VBOX_INFO_TIMEOUT = 20
VBOX_INFO_TIMEOUT_MIN = 10
VBOX_INFO_TIMEOUT_MAX = 60
VBOX_PROBE_TIMEOUT = 20
VBOX_PROBE_TIMEOUT_MIN = 10
VBOX_PROBE_TIMEOUT_MAX = 30
VBOX_START_TIMEOUT_DEFAULT = 120
VBOX_STOP_TIMEOUT_DEFAULT = 120
VBOX_RESTART_TIMEOUT_DEFAULT = 120
VBOX_GA_MEDIA_TIMEOUT = 30
VBOX_SCREENSHOT_TIMEOUT = 30
VBOX_LOCK_TIMEOUT = 30

VBOX_START_TIMEOUT_MIN = 30
VBOX_START_TIMEOUT_MAX = 600
VBOX_STOP_TIMEOUT_MIN = 30
VBOX_STOP_TIMEOUT_MAX = 600
VBOX_RESTART_TIMEOUT_MIN = 30
VBOX_RESTART_TIMEOUT_MAX = 600
VBOX_EXEC_TIMEOUT_DEFAULT = 60
VBOX_EXEC_TIMEOUT_MIN = 1
VBOX_EXEC_TIMEOUT_MAX = 600
VBOX_TRANSFER_TIMEOUT_DEFAULT = 120
VBOX_TRANSFER_TIMEOUT_MIN = 10
VBOX_TRANSFER_TIMEOUT_MAX = 600
VBOX_GUESTCONTROL_TIMEOUT_MAX_MS = 1_800_000
VBOX_BOOTSTRAP_TIMEOUT_DEFAULT = 600
VBOX_BOOTSTRAP_TIMEOUT_MIN = 60
VBOX_BOOTSTRAP_TIMEOUT_MAX = 1800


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
# VALIDACIÓN DE CAMPOS VIRTUALBOX (C-01..C-07)
# =============================================================================

_VBOX_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

_SECRET_CONFIG_KEY_RE = re.compile(
    r"(password|passwd|secret|token|private_key)",
    re.IGNORECASE,
)

_CONTROL_CHARS_RE = re.compile(r"[\x00\r\n]")

_VALID_OS = ("windows", "linux")


def _iter_json_key_paths(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Recorre el JSON y devuelve (ruta_legible, clave) para cada objeto."""
    found: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            key_text = str(key)
            path = f"{prefix}.{key_text}" if prefix else key_text
            found.append((path, key_text))
            found.extend(_iter_json_key_paths(item, path))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(_iter_json_key_paths(item, f"{prefix}[{index}]"))
    return found


def _assert_no_secret_keys(raw: Any) -> None:
    """
    C-04: rechaza cualquier clave que parezca un secreto, en cualquier nivel.

    El mensaje indica explícitamente usar `password_b64` por llamada. Nunca se
    incluye el valor de la clave en el error.
    """
    for key_path, key in _iter_json_key_paths(raw):
        if _SECRET_CONFIG_KEY_RE.search(key):
            raise ValueError(
                f"{MACHINES_FILE}: clave prohibida {key!r} en {key_path}. "
                "machines.json NUNCA debe almacenar secretos; envía el secreto "
                "en cada llamada como 'password_b64' (base64 UTF-8)."
            )


def _validate_machine_entry(name: str, entry: dict[str, Any]) -> None:
    """Valida una entrada individual de `machines` (C-01..C-03, C-07)."""
    host = entry.get("ssh_host")
    if not isinstance(host, str) or not host.strip():
        raise ValueError(
            f"{MACHINES_FILE}: la máquina '{name}' no tiene un 'ssh_host' "
            f"válido (cadena no vacía); encontrado {host!r}."
        )

    if "os" in entry and entry.get("os") is not None:
        os_value = entry.get("os")
        if not isinstance(os_value, str) or os_value not in _VALID_OS:
            raise ValueError(
                f"{MACHINES_FILE}: la máquina '{name}' tiene 'os' inválido "
                f"({os_value!r}). Valores permitidos: 'windows' o 'linux'."
            )

    if "vbox_uuid" in entry and entry.get("vbox_uuid") is not None:
        uuid_value = entry.get("vbox_uuid")
        if not isinstance(uuid_value, str) or not _VBOX_UUID_RE.fullmatch(
            uuid_value.strip()
        ):
            raise ValueError(
                f"{MACHINES_FILE}: la máquina '{name}' tiene 'vbox_uuid' inválido "
                f"({uuid_value!r}). Debe cumplir el formato UUID estándar "
                "(8-4-4-4-12 caracteres hexadecimales)."
            )

    for field in ("ssh_user", "vbox_gc_user", "vbox_gc_domain"):
        if field not in entry or entry.get(field) is None:
            continue
        value = entry.get(field)
        if not isinstance(value, str):
            raise ValueError(
                f"{MACHINES_FILE}: la máquina '{name}' tiene '{field}' no textual "
                f"({type(value).__name__}). Debe ser una cadena."
            )
        if _CONTROL_CHARS_RE.search(value):
            raise ValueError(
                f"{MACHINES_FILE}: la máquina '{name}' tiene '{field}' con NUL o "
                "saltos de línea. Elimínalos: se usan como argumentos de procesos."
            )

    if "vbox_vm" in entry and entry.get("vbox_vm") is not None:
        vbox_vm = entry.get("vbox_vm")
        if not isinstance(vbox_vm, str):
            raise ValueError(
                f"{MACHINES_FILE}: la máquina '{name}' tiene 'vbox_vm' no textual "
                f"({type(vbox_vm).__name__}). Debe ser una cadena."
            )
        if _CONTROL_CHARS_RE.search(vbox_vm):
            raise ValueError(
                f"{MACHINES_FILE}: la máquina '{name}' tiene 'vbox_vm' con NUL o "
                "saltos de línea."
            )
        if not vbox_vm.strip():
            raise ValueError(
                f"{MACHINES_FILE}: la máquina '{name}' tiene 'vbox_vm' vacío. "
                "Elimina el campo si no aplica o indica el nombre registrado."
            )


def get_vbox_reference(data: dict[str, Any]) -> tuple[str | None, str | None]:
    """
    Devuelve `(referencia, campo)` con la precedencia C-06 (UUID gana).

    Si ambos campos están presentes, `vbox_uuid` es la referencia. La
    comprobación de que ambos apunten a la misma VM se hace en
    `core.vbox.resolve_vm`, que devuelve `VM_AMBIGUOUS` y no continúa si no
    coinciden. Aquí solo se selecciona la referencia.
    """
    if not isinstance(data, dict):
        return None, None
    uuid_value = str(data.get("vbox_uuid") or "").strip()
    if uuid_value:
        return uuid_value, "vbox_uuid"
    name_value = str(data.get("vbox_vm") or "").strip()
    if name_value:
        return name_value, "vbox_vm"
    return None, None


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

    # C-04: ningún secreto puede vivir en el JSON, en ningún nivel.
    _assert_no_secret_keys(raw)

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
        _validate_machine_entry(name, entry)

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
