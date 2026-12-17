"""
core/vbox.py - Capa base de VirtualBox (descubrimiento, ejecución y parseo).

Este módulo es la fundación de la Fase 1/4A de la especificación VBox+GA:
descubre `VBoxManage`, lo ejecuta sin shell, parsea salidas, resuelve alias de
`machines.json` a VMs reales, normaliza estados, expone locks por VM y ofrece
helpers de medios de Guest Additions y captura de pantalla.

Contratos importantes:

- Los errores OPERATIVOS (VBoxManage ausente, timeout, VM inexistente, lock
  ocupado...) se devuelven como envelope estructurado; NO se lanzan.
- Los errores de PROGRAMACIÓN o de parámetros inválidos (por ejemplo, un
  `operation` desconocido en `run_vbox_locked`) sí lanzan `ValueError`.
- Nunca se usa `shell=True`. Todos los argv son listas.
- Nunca se incluyen secretos en mensajes ni detalles: todo texto de salida se
  pasa por `core.audit.sanitize_text`.
"""

from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Sequence

from .audit import sanitize_text
from .config import (
    HOST_OS,
    IS_WINDOWS,
    MAX_OUTPUT_CHARS,
    VBOX_GA_MEDIA_TIMEOUT,
    VBOX_INFO_TIMEOUT,
    VBOX_LIST_TIMEOUT,
    VBOX_LOCK_TIMEOUT,
    VBOX_SCREENSHOT_TIMEOUT,
    get_vbox_reference,
    load_machines_config,
)
from .paths import DEFAULT_DOWNLOAD_ROOT

# =============================================================================
# CONSTANTES PÚBLICAS
# =============================================================================

VBOXMANAGE_ENV_VAR = "VBOXMANAGE_PATH"
VBOXMANAGE_DOWNLOAD_URL = "https://www.virtualbox.org/wiki/Downloads"

#: Operaciones que la especificación (§6.3) obliga a serializar por VM.
LOCKED_VBOX_OPERATIONS: frozenset[str] = frozenset({
    "start",
    "stop",
    "restart",
    "storageattach",
    "upgradega",
})

#: Patrón obligatorio del nombre de captura (§9.4 / SEC-09).
SCREENSHOT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}\.png$")

_STATE_TABLE: dict[str, tuple[str, bool]] = {
    "poweroff": ("poweroff", False),
    "running": ("running", True),
    "paused": ("paused", False),
    "saved": ("saved", False),
    "aborted": ("aborted", False),
    "starting": ("starting", False),
    "stopping": ("stopping", False),
    "restoring": ("restoring", False),
    "snapshotting": ("snapshotting", False),
    "deleting": ("deleting", False),
}

_LINUX_OSTYPE_MARKERS = (
    "ubuntu",
    "linux",
    "debian",
    "mint",
    "fedora",
    "red hat",
    "centos",
    "oracle",
    "suse",
)

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

_VBOX_ERROR_LINE_RE = re.compile(
    r"(?im)^\s*VBoxManage(?:\.exe)?:\s*error:\s*(?P<message>.+?)\s*$"
)

_MACHINEREADABLE_RE = re.compile(
    r'^\s*(?P<key>"(?:[^"\\]|\\.)*"|[^=]+?)\s*=(?P<value>.*)$'
)

_LIST_VMS_QUOTED_RE = re.compile(
    r'^\s*"(?P<name>(?:[^"\\]|\\.)*)"\s+\{(?P<uuid>[0-9a-fA-F-]{36})\}\s*$'
)
_LIST_VMS_PLAIN_RE = re.compile(
    r"^\s*(?P<name>.+?)\s+\{(?P<uuid>[0-9a-fA-F-]{36})\}\s*$"
)

_CONTROLLER_NAME_RE = re.compile(r"^storagecontrollername(\d+)$", re.IGNORECASE)
_CONTROLLER_TYPE_RE = re.compile(r"^storagecontrollertype(\d+)$", re.IGNORECASE)
_CONTROLLER_PORTCOUNT_RE = re.compile(
    r"^storagecontrollerportcount(\d+)$", re.IGNORECASE
)
_ATTACHMENT_KEY_RE = re.compile(r"^(?P<controller>.+)-(?P<port>\d+)-(?P<device>\d+)$")
_SHARED_NAME_RE = re.compile(r"^SharedFolderNameMachineMapping(\d+)$", re.IGNORECASE)
_SHARED_PATH_RE = re.compile(r"^SharedFolderPathMachineMapping(\d+)$", re.IGNORECASE)
_SHARED_WRITABLE_RE = re.compile(
    r"^SharedFolderWritableMachineMapping(\d+)$", re.IGNORECASE
)

# =============================================================================
# ESTADO INTERNO (descubrimiento y locks)
# =============================================================================

_DISCOVERY_LOCK = threading.Lock()
_VBOXMANAGE_CACHE: str | None = None

_VM_LOCKS_GUARD = threading.Lock()
_VM_LOCKS: dict[str, threading.Lock] = {}


# =============================================================================
# HELPERS INTERNOS
# =============================================================================

def _clean(text: Any) -> str:
    """Convierte a texto y aplica el redactor de secretos del proyecto."""
    return sanitize_text("" if text is None else str(text))


def _sanitize_value(value: Any) -> Any:
    """Sanitiza recursivamente strings de un detalle estructurado."""
    if isinstance(value, str):
        return _clean(value)
    if isinstance(value, dict):
        return {key: _sanitize_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in value]
    return value


def vbox_error(
    code: str,
    message: str,
    *,
    details: dict[str, Any] | None = None,
    next_actions: Sequence[str] | None = None,
) -> dict[str, Any]:
    """
    Construye el envelope operativo común (§13.1).

    Args:
        code: Código del catálogo de errores (VBOX_NOT_FOUND, VM_BUSY...).
        message: Mensaje accionable en español.
        details: Datos de diagnóstico sin secretos.
        next_actions: Acciones sugeridas para el agente.

    Returns:
        Diccionario `{"ok": False, "error", "message", "details", "next_actions"}`.
    """
    return {
        "ok": False,
        "error": str(code),
        "message": _clean(message),
        "details": _sanitize_value(dict(details or {})),
        "next_actions": [_clean(item) for item in (next_actions or [])],
    }


def _candidate_paths() -> list[Path]:
    """Rutas candidatas de VBoxManage en el orden normativo de §6.1."""
    candidates: list[Path] = []

    env_value = os.environ.get(VBOXMANAGE_ENV_VAR, "").strip().strip('"')
    if env_value:
        candidates.append(Path(env_value).expanduser())

    for name in ("VBoxManage", "VBoxManage.exe"):
        found = shutil.which(name)
        if found:
            candidates.append(Path(found))

    if IS_WINDOWS:
        for env_name in ("ProgramFiles", "ProgramFiles(x86)"):
            base = os.environ.get(env_name)
            if base:
                candidates.append(Path(base) / "Oracle" / "VirtualBox" / "VBoxManage.exe")
        # Respaldo literal solo si la variable de entorno no estaba definida.
        if not os.environ.get("ProgramFiles"):
            candidates.append(
                Path(r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe")
            )
        if not os.environ.get("ProgramFiles(x86)"):
            candidates.append(
                Path(r"C:\Program Files (x86)\Oracle\VirtualBox\VBoxManage.exe")
            )
    elif HOST_OS == "Darwin":
        candidates.append(
            Path("/Applications/VirtualBox.app/Contents/MacOS/VBoxManage")
        )
    else:
        candidates.append(Path("/usr/bin/VBoxManage"))
        candidates.append(Path("/usr/local/bin/VBoxManage"))

    return candidates


def discover_vboxmanage(force_refresh: bool = False) -> str | None:
    """
    Localiza `VBoxManage` siguiendo el orden normativo de §6.1.

    El resultado se cachea en proceso y la caché se invalida sola si la ruta
    cacheada deja de existir (VB-01).

    Args:
        force_refresh: Ignora la caché y vuelve a buscar.

    Returns:
        Ruta absoluta al ejecutable, o `None` si no se encontró.
    """
    global _VBOXMANAGE_CACHE

    with _DISCOVERY_LOCK:
        if not force_refresh and _VBOXMANAGE_CACHE:
            try:
                if Path(_VBOXMANAGE_CACHE).is_file():
                    return _VBOXMANAGE_CACHE
            except OSError:
                pass
            _VBOXMANAGE_CACHE = None

        seen: set[str] = set()
        for candidate in _candidate_paths():
            try:
                if not candidate.is_absolute() or not candidate.is_file():
                    continue
                resolved = candidate.resolve()
                key = str(resolved).casefold() if IS_WINDOWS else str(resolved)
                if key in seen:
                    continue
                seen.add(key)
                _VBOXMANAGE_CACHE = str(resolved)
                return _VBOXMANAGE_CACHE
            except (OSError, RuntimeError, ValueError):
                continue
        return None


def reset_vboxmanage_cache() -> None:
    """Invalida la caché de descubrimiento (útil en tests y diagnósticos)."""
    global _VBOXMANAGE_CACHE
    with _DISCOVERY_LOCK:
        _VBOXMANAGE_CACHE = None


def vbox_not_found_error() -> dict[str, Any]:
    """Envelope `VBOX_NOT_FOUND` con enlace de descarga e instrucción."""
    searched = [str(path) for path in _candidate_paths()]
    return vbox_error(
        "VBOX_NOT_FOUND",
        "No se encontró VBoxManage. Instala VirtualBox desde "
        f"{VBOXMANAGE_DOWNLOAD_URL} o define la variable de entorno "
        f"{VBOXMANAGE_ENV_VAR} con la ruta absoluta al ejecutable.",
        details={
            "env_var": VBOXMANAGE_ENV_VAR,
            "download_url": VBOXMANAGE_DOWNLOAD_URL,
            "searched": searched,
        },
        next_actions=[
            f"Instala VirtualBox desde {VBOXMANAGE_DOWNLOAD_URL}.",
            "Si ya está instalado, define VBOXMANAGE_PATH con la ruta absoluta a "
            r"VBoxManage.exe (por ejemplo C:\Program Files\Oracle\VirtualBox\VBoxManage.exe).",
            "Reinicia el servidor MCP después de definir la variable para limpiar la caché.",
        ],
    )


def _truncate_output(
    text: str, max_chars: int | None = None
) -> tuple[str, bool]:
    """Trunca conservando el inicio y el final (§6.2 / LIM-01)."""
    value = "" if text is None else str(text)
    limit = MAX_OUTPUT_CHARS if max_chars is None else int(max_chars)
    if limit <= 0 or len(value) <= limit:
        return value, False
    omitted = len(value) - limit
    marker = f"\n... [salida truncada: {omitted} caracteres omitidos] ...\n"
    budget = max(limit - len(marker), 2)
    head = budget // 2
    tail = budget - head
    return value[:head] + marker + (value[-tail:] if tail else ""), True


def extract_vbox_error(text: str) -> str | None:
    """
    Extrae las líneas `VBoxManage.exe: error:` de una salida.

    Acepta también `VBoxManage: error:` (Linux/macOS). Devuelve el texto de los
    errores unido por saltos de línea, o `None` si no hay ninguno.
    """
    if not text:
        return None
    matches = [match.group("message").strip() for match in _VBOX_ERROR_LINE_RE.finditer(text)]
    return "\n".join(item for item in matches if item) or None


def _coerce_text(value: Any) -> str:
    """Normaliza el stdout/stderr de `TimeoutExpired` (str o bytes)."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _result_text(result: dict[str, Any]) -> str:
    """Texto agregado de un resultado para clasificar errores de VBoxManage."""
    details = result.get("details")
    vbox_message = ""
    if isinstance(details, dict):
        vbox_message = str(details.get("vbox_error") or "")
    return "\n".join(
        item
        for item in (
            vbox_message,
            str(result.get("stderr") or ""),
            str(result.get("stdout") or ""),
        )
        if item
    )


def _looks_like_machine_not_found(text: str) -> bool:
    lowered = (text or "").casefold()
    return any(
        marker in lowered
        for marker in (
            "could not find a registered machine",
            "machine not registered",
            "not registered",
            "does not exist",
            "no está registrada",
        )
    )


def _vbox_error_actions(text: str) -> list[str]:
    lowered = (text or "").casefold()
    actions = [
        "Revisa details.vbox_error y comprueba las VMs con 'VBoxManage list vms'.",
    ]
    if any(
        marker in lowered
        for marker in ("e_accessdenied", "access denied", "permission denied")
    ):
        actions.append(
            "Ejecuta el MCP con el usuario propietario de las VMs o define "
            "VBOX_USER_HOME apuntando al perfil correcto."
        )
    if _looks_like_machine_not_found(lowered):
        actions.append(
            "Verifica que la VM existe para el usuario actual y corrige "
            "vbox_vm/vbox_uuid en config/machines.json."
        )
    return actions


# =============================================================================
# EJECUCIÓN
# =============================================================================

def run_vbox(
    args: Sequence[str],
    *,
    timeout: int = VBOX_INFO_TIMEOUT,
    allow_nonzero: bool = False,
) -> dict[str, Any]:
    """
    Ejecuta `VBoxManage` con una lista de argumentos, sin shell.

    Args:
        args: Argumentos posteriores al ejecutable (p. ej. `["list", "vms"]`).
        timeout: Timeout del proceso en segundos.
        allow_nonzero: Si es True, un código distinto de 0 con stdout parseable
            y sin línea de error de VBoxManage se considera lectura válida.

    Returns:
        En éxito: `{"ok": True, "return_code", "stdout", "stderr", "truncated",
        "command", "vbox_error", "duration_ms"}`.
        En error operativo: envelope de `vbox_error` con los mismos campos de
        salida para diagnóstico (sin lanzar excepción).
    """
    if isinstance(args, (str, bytes)):
        raise TypeError("args debe ser una lista de argumentos, no una cadena.")
    argv = [str(item) for item in args]
    if timeout is None or float(timeout) <= 0:
        raise ValueError("timeout debe ser un número positivo de segundos.")

    executable = discover_vboxmanage()
    if not executable:
        return vbox_not_found_error()

    full_argv = [executable, *argv]
    started = time.monotonic()
    run_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "capture_output": True,
        "timeout": float(timeout),
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "check": False,
    }
    if IS_WINDOWS:
        run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    try:
        completed = subprocess.run(full_argv, **run_kwargs)
    except subprocess.TimeoutExpired as exc:
        stdout, stdout_truncated = _truncate_output(_coerce_text(exc.stdout))
        stderr, stderr_truncated = _truncate_output(_coerce_text(exc.stderr))
        envelope = vbox_error(
            "TIMEOUT",
            f"VBoxManage excedió el timeout de {timeout} segundos.",
            details={
                "timeout_seconds": timeout,
                "command": argv,
                "vbox_error": extract_vbox_error(stdout + "\n" + stderr),
            },
            next_actions=[
                "Aumenta timeout_seconds si la operación es legítimamente lenta.",
                "Revisa el estado de la VM antes de reintentar.",
            ],
        )
        envelope.update(
            {
                "return_code": -1,
                "stdout": _clean(stdout),
                "stderr": _clean(stderr),
                "truncated": stdout_truncated or stderr_truncated,
                "command": full_argv,
                "duration_ms": int((time.monotonic() - started) * 1000),
            }
        )
        return envelope
    except FileNotFoundError:
        reset_vboxmanage_cache()
        envelope = vbox_not_found_error()
        envelope["details"] = _sanitize_value(
            {**envelope.get("details", {}), "path": executable, "command": argv}
        )
        return envelope
    except OSError as exc:
        return vbox_error(
            "VBOX_ERROR",
            f"No se pudo ejecutar VBoxManage: {exc}",
            details={"command": argv, "exception": type(exc).__name__},
            next_actions=[
                "Comprueba permisos de ejecución y que la ruta no esté bloqueada.",
            ],
        )

    stdout, stdout_truncated = _truncate_output(completed.stdout or "")
    stderr, stderr_truncated = _truncate_output(completed.stderr or "")
    vbox_error_text = extract_vbox_error(stdout + "\n" + stderr)
    return_code = int(completed.returncode)
    duration_ms = int((time.monotonic() - started) * 1000)

    success = return_code == 0 or (
        allow_nonzero
        and bool(stdout.strip())
        and vbox_error_text is None
    )

    if success:
        return {
            "ok": True,
            "return_code": return_code,
            "stdout": _clean(stdout),
            "stderr": _clean(stderr),
            "truncated": stdout_truncated or stderr_truncated,
            "command": full_argv,
            "vbox_error": _clean(vbox_error_text) if vbox_error_text else None,
            "duration_ms": duration_ms,
        }

    message = f"VBoxManage devolvió el código {return_code}."
    if vbox_error_text:
        message += f" {vbox_error_text}"
    envelope = vbox_error(
        "VBOX_ERROR",
        message,
        details={
            "return_code": return_code,
            "vbox_error": vbox_error_text,
            "command": argv,
            "stderr_tail": stderr[-1500:] if stderr else "",
        },
        next_actions=_vbox_error_actions(vbox_error_text or stderr),
    )
    envelope.update(
        {
            "return_code": return_code,
            "stdout": _clean(stdout),
            "stderr": _clean(stderr),
            "truncated": stdout_truncated or stderr_truncated,
            "command": full_argv,
            "vbox_error": _clean(vbox_error_text) if vbox_error_text else None,
            "duration_ms": duration_ms,
        }
    )
    return envelope


# =============================================================================
# LOCKS POR VM
# =============================================================================

def _lock_for(key: str) -> threading.Lock:
    with _VM_LOCKS_GUARD:
        lock = _VM_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _VM_LOCKS[key] = lock
        return lock


def machine_lock_key(machine: str) -> str:
    """
    Devuelve la clave de lock de un alias: UUID si existe, si no nombre.

    No valida que la VM exista; eso lo hace `resolve_vm`. Si el alias no está
    configurado se usa el propio alias como última defensa.
    """
    alias = str(machine or "").strip()
    try:
        machines = load_machines_config().get("machines", {})
    except (FileNotFoundError, ValueError, OSError):
        machines = {}
    entry = machines.get(alias) if isinstance(machines, dict) else None
    if isinstance(entry, dict):
        uuid_value = str(entry.get("vbox_uuid") or "").strip()
        if uuid_value:
            return uuid_value.casefold()
        name_value = str(entry.get("vbox_vm") or "").strip()
        if name_value:
            return name_value
    return alias


def acquire_vm_lock(key: str, timeout: float = VBOX_LOCK_TIMEOUT) -> bool:
    """
    Intenta adquirir el lock de una VM.

    Args:
        key: UUID o nombre de la VM.
        timeout: Segundos de espera (30 por defecto, §6.3).

    Returns:
        True si se adquirió; False si se agotó el timeout.
    """
    normalized = str(key or "").strip()
    if not normalized:
        raise ValueError("La clave del lock no puede estar vacía.")
    try:
        wait = float(timeout)
    except (TypeError, ValueError):
        raise ValueError("timeout del lock debe ser un número positivo.") from None
    if wait < 0:
        raise ValueError("timeout del lock no puede ser negativo.")
    return _lock_for(normalized).acquire(timeout=wait)


def release_vm_lock(key: str) -> None:
    """Libera el lock de una VM si está tomado."""
    normalized = str(key or "").strip()
    if not normalized:
        return
    lock = _lock_for(normalized)
    if lock.locked():
        try:
            lock.release()
        except RuntimeError:  # pragma: no cover - carrera defensiva
            pass


@contextmanager
def vm_lock(
    key: str, timeout: float = VBOX_LOCK_TIMEOUT
) -> Iterator[bool]:
    """
    Context manager de lock por VM.

    Produce `True` si se adquirió y `False` si se agotó el timeout. El
    llamador DEBE comprobar el valor y devolver `VM_BUSY` cuando sea `False`:

        with vm_lock(key) as acquired:
            if not acquired:
                return vm_busy_error(machine, "start")

    La liberación se hace SIEMPRE en `finally` cuando se adquirió.
    """
    acquired = acquire_vm_lock(key, timeout)
    try:
        yield acquired
    finally:
        if acquired:
            release_vm_lock(key)


def vm_busy_error(machine: str, operation: str | None = None) -> dict[str, Any]:
    """Envelope `VM_BUSY` para una operación que no pudo tomar el lock."""
    details: dict[str, Any] = {
        "machine": machine,
        "lock_timeout_seconds": VBOX_LOCK_TIMEOUT,
    }
    if operation:
        details["operation"] = operation
    return vbox_error(
        "VM_BUSY",
        f"La VM '{machine}' tiene otra operación en curso; no se pudo adquirir "
        f"el lock en {VBOX_LOCK_TIMEOUT} segundos.",
        details=details,
        next_actions=[
            "Espera a que termine la operación actual y reintenta.",
            "No lances start/stop/restart/storageattach/upgradega en paralelo sobre la misma VM.",
        ],
    )


def run_vbox_locked(
    machine: str,
    operation: str,
    args: Sequence[str],
    *,
    timeout: int = VBOX_INFO_TIMEOUT,
    lock_timeout: float = VBOX_LOCK_TIMEOUT,
) -> dict[str, Any]:
    """
    Ejecuta VBoxManage bajo el lock de la VM.

    Args:
        machine: Alias de `machines.json` (para resolver la clave del lock).
        operation: Una de `LOCKED_VBOX_OPERATIONS`.
        args: Argumentos de VBoxManage.
        timeout: Timeout del proceso.
        lock_timeout: Segundos de espera del lock.

    Returns:
        Resultado de `run_vbox` o envelope `VM_BUSY`.
    """
    if operation not in LOCKED_VBOX_OPERATIONS:
        raise ValueError(
            f"Operación con lock no válida: {operation!r}. "
            f"Permitidas: {', '.join(sorted(LOCKED_VBOX_OPERATIONS))}."
        )
    key = machine_lock_key(machine)
    with vm_lock(key, timeout=lock_timeout) as acquired:
        if not acquired:
            return vm_busy_error(machine, operation)
        return run_vbox(args, timeout=timeout)


def reset_vm_locks() -> None:
    """Limpia el registro de locks. Solo para tests aislados."""
    with _VM_LOCKS_GUARD:
        _VM_LOCKS.clear()


# =============================================================================
# PARSEO DE SALIDAS
# =============================================================================

def _unescape_vbox(value: str) -> str:
    """
    Desescapa secuencias C-style de VBoxManage (`\\\\` -> `\\`, `\\"` -> `"`).

    VBoxManage duplica las barras invertidas en `--machinereadable`
    (`C:\\\\Users\\\\...`); sin este paso las rutas devueltas al agente
    tendrían barras dobles y los fingerprints de rutas no coincidirían.
    """
    result: list[str] = []
    index = 0
    text = "" if value is None else str(value)
    while index < len(text):
        char = text[index]
        if char == "\\" and index + 1 < len(text) and text[index + 1] in ('\\', '"'):
            result.append(text[index + 1])
            index += 2
            continue
        result.append(char)
        index += 1
    return "".join(result)


def _unquote(value: str) -> str:
    """Quita comillas externas y desescapa secuencias de VBoxManage."""
    text = "" if value is None else str(value)
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = _unescape_vbox(text[1:-1])
    return text


def _int_or_none(value: Any) -> int | None:
    """Convierte a int de forma tolerante; devuelve None si no es numérico."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return int(text, 10)
    except (TypeError, ValueError):
        return None


def _bool_on_off(value: Any) -> bool | None:
    """Convierte `on`/`off` de VBoxManage a bool; ausente -> None."""
    if value is None:
        return None
    lowered = str(value).strip().casefold()
    if lowered == "on":
        return True
    if lowered == "off":
        return False
    return None


def parse_machinereadable(output: str) -> dict[str, str]:
    """
    Parsea `showvminfo --machinereadable` a un diccionario clave=valor.

    - Quita las comillas externas de claves y valores.
    - Conserva las claves entrecomilladas como `"IDE-0-0"` sin comillas.
    - No interpreta tipos: todo valor es string.
    """
    result: dict[str, str] = {}
    for line in (output or "").splitlines():
        if "=" not in line:
            continue
        match = _MACHINEREADABLE_RE.match(line)
        if not match:
            continue
        key = _unquote(match.group("key").strip())
        result[key] = _unquote(match.group("value").strip())
    return result


def parse_list_vms(output: str) -> list[dict[str, str]]:
    """
    Parsea la salida de `VBoxManage list vms` (`"Name" {uuid}`).

    Returns:
        Lista de `{"name": str, "uuid": str}`; las líneas no reconocidas se
        ignoran.
    """
    vms: list[dict[str, str]] = []
    for line in (output or "").splitlines():
        if not line.strip():
            continue
        match = _LIST_VMS_QUOTED_RE.match(line)
        if match:
            name = _unescape_vbox(match.group("name"))
        else:
            match = _LIST_VMS_PLAIN_RE.match(line)
            if not match:
                continue
            name = match.group("name").strip()
        vms.append({"name": name, "uuid": match.group("uuid").lower()})
    return vms


def normalize_state(state_raw: str | None) -> dict[str, Any]:
    """
    Normaliza un `VMState` según la tabla §7.2.

    Returns:
        `{"state": <estado interno>, "state_raw": <valor original>,
        "is_running": bool}`.
    """
    raw_value = None if state_raw is None else str(state_raw).strip()
    internal, running = _STATE_TABLE.get(
        (raw_value or "").casefold(), ("unknown", False)
    )
    return {"state": internal, "state_raw": raw_value or None, "is_running": running}


def infer_os(ostype: str | None, configured_os: str | None = None) -> str:
    """
    Infiere `windows`/`linux`/`unknown` desde `ostype` (§7.4).

    `configured_os` (valor de machines.json.os) tiene precedencia (OS-01).
    """
    if configured_os in ("windows", "linux"):
        return configured_os
    text = (ostype or "").casefold()
    if text.startswith("windows"):
        return "windows"
    if any(marker in text for marker in _LINUX_OSTYPE_MARKERS):
        return "linux"
    return "unknown"


def _storage_controllers(raw: dict[str, str]) -> list[dict[str, Any]]:
    """Extrae los controladores de almacenamiento declarados por VBoxManage."""
    controllers: list[dict[str, Any]] = []
    for key, value in raw.items():
        match = _CONTROLLER_NAME_RE.match(key)
        if not match:
            continue
        index = int(match.group(1))
        controller_type = raw.get(f"storagecontrollertype{index}", "")
        port_count = _int_or_none(
            raw.get(f"storagecontrollerportcount{index}")
        )
        controllers.append(
            {
                "index": index,
                "name": value,
                "type": controller_type,
                "port_count": port_count,
            }
        )
    controllers.sort(key=lambda item: item["index"])
    return controllers


def parse_storage_attachments(
    raw: dict[str, str] | str,
    *,
    include_empty: bool = False,
) -> list[dict[str, Any]]:
    """
    Extrae las entradas de storage `<CTL>-<port>-<device>`.

    Args:
        raw: Diccionario de `parse_machinereadable` o texto machinereadable.
        include_empty: Si es True incluye `none` y `emptydrive` (necesario para
            buscar slots DVD libres). Si es False solo medios reales.

    Returns:
        Lista ordenada por controlador, puerto y dispositivo.
    """
    if isinstance(raw, str):
        raw = parse_machinereadable(raw)
    controllers = {item["name"]: item for item in _storage_controllers(raw)}
    attachments: list[dict[str, Any]] = []
    for key, value in raw.items():
        match = _ATTACHMENT_KEY_RE.match(key)
        if not match:
            continue
        controller_name = match.group("controller")
        controller = controllers.get(controller_name)
        if controller is None:
            continue
        medium = "" if value is None else str(value)
        lowered = medium.casefold()
        if not include_empty and lowered in ("none", "emptydrive"):
            continue
        if lowered in ("none", "emptydrive"):
            kind = "empty"
        else:
            suffix = Path(medium).suffix.casefold()
            if suffix in (".vdi", ".vhd", ".vhdx", ".vmdk", ".hdd", ".qcow", ".qcow2"):
                kind = "hdd"
            elif suffix in (".iso", ".dmg"):
                kind = "dvd"
            else:
                kind = "unknown"
        attachments.append(
            {
                "controller": controller_name,
                "controller_type": controller["type"],
                "port": int(match.group("port")),
                "device": int(match.group("device")),
                "medium": medium,
                "kind": kind,
            }
        )
    order = {
        item["name"]: item["index"] for item in controllers.values()
    }
    attachments.sort(
        key=lambda item: (
            order.get(item["controller"], 0),
            item["port"],
            item["device"],
        )
    )
    return attachments


def _parse_nics(raw: dict[str, str]) -> list[dict[str, Any]]:
    nics: list[dict[str, Any]] = []
    for index in range(1, 9):
        nic_type = raw.get(f"nic{index}")
        if nic_type is None or str(nic_type).strip().casefold() == "none":
            continue
        nics.append(
            {
                "index": index,
                "type": nic_type,
                "hostonly_adapter": raw.get(f"hostonlyadapter{index}") or None,
                "mac": raw.get(f"macaddress{index}") or None,
                "cable_connected": _bool_on_off(raw.get(f"cableconnected{index}")),
            }
        )
    return nics


def _parse_shared_folders(raw: dict[str, str]) -> list[dict[str, Any]]:
    names: dict[int, str] = {}
    paths: dict[int, str] = {}
    writable: dict[int, bool | None] = {}
    for key, value in raw.items():
        for pattern, target, is_boolean in (
            (_SHARED_NAME_RE, names, False),
            (_SHARED_PATH_RE, paths, False),
            (_SHARED_WRITABLE_RE, writable, True),
        ):
            match = pattern.match(key)
            if match:
                index = int(match.group(1))
                target[index] = _bool_on_off(value) if is_boolean else value
                break
    folders: list[dict[str, Any]] = []
    for index in sorted(set(names) | set(paths)):
        folders.append(
            {
                "name": names.get(index, ""),
                "path": paths.get(index, ""),
                "writable": writable.get(index),
            }
        )
    return folders


def parse_showvminfo(
    output: str, configured_os: str | None = None
) -> dict[str, Any]:
    """
    Parsea `showvminfo --machinereadable` y devuelve el modelo §10.2.

    Conserva `state_raw`, normaliza el estado, deja `None` en GA ausente e
    infiere el OS respetando `configured_os`. NO incluye CfgFile, LogFldr,
    SnapFldr ni NvramFile.
    """
    raw = parse_machinereadable(output)
    state_info = normalize_state(raw.get("VMState", raw.get("state")))
    ga_runlevel = _int_or_none(raw.get("GuestAdditionsRunLevel"))
    ga_version = raw.get("GuestAdditionsVersion") or None
    if ga_version is not None and not str(ga_version).strip():
        ga_version = None
    state = state_info["state"]
    guestcontrol_ready = bool(
        state == "running" and ga_runlevel is not None and ga_runlevel >= 1
    )

    return {
        "name": raw.get("name"),
        "uuid": raw.get("UUID"),
        "state": state,
        "state_raw": state_info["state_raw"],
        "is_running": state_info["is_running"],
        "ostype": raw.get("ostype"),
        "os": infer_os(raw.get("ostype"), configured_os),
        "memory_mb": _int_or_none(raw.get("memory")),
        "cpus": _int_or_none(raw.get("cpus")),
        "firmware": (raw.get("firmware") or "").casefold() or None,
        "graphics_controller": (
            (raw.get("graphicscontroller") or "").casefold() or None
        ),
        "vram_mb": _int_or_none(raw.get("vram")),
        "ga": {"runlevel": ga_runlevel, "version": ga_version},
        "guestcontrol_ready": guestcontrol_ready,
        "nics": _parse_nics(raw),
        "storage": [
            {
                "controller": item["controller"],
                "controller_type": item["controller_type"],
                "port": item["port"],
                "device": item["device"],
                "medium": item["medium"],
                "kind": item["kind"],
            }
            for item in parse_storage_attachments(raw, include_empty=False)
        ],
        "shared_folders": _parse_shared_folders(raw),
    }


# =============================================================================
# RESOLUCIÓN DE VM
# =============================================================================

def _machines_safe() -> tuple[dict[str, Any], str | None]:
    """Carga machines.json sin lanzar; devuelve (máquinas, warning)."""
    try:
        config = load_machines_config()
    except (FileNotFoundError, ValueError, OSError) as exc:
        return {}, f"No se pudo cargar machines.json: {exc}"
    machines = config.get("machines", {})
    if not isinstance(machines, dict):
        return {}, "machines.json no contiene un objeto 'machines' válido."
    return machines, None


def _read_vm(
    ref: str,
    configured_os: str | None,
    timeout: int,
) -> dict[str, Any]:
    """
    Ejecuta showvminfo para una referencia.

    Returns:
        `{"ok": True, "vm": ...}` en éxito;
        `{"ok": False, "fatal": True, "result": res}` si el fallo no es
        "máquina no encontrada";
        `{"ok": False, "fatal": False, "result": res}` si la referencia no
        existe para VirtualBox.
    """
    result = run_vbox(
        ["showvminfo", ref, "--machinereadable"],
        timeout=timeout,
    )
    if result.get("ok"):
        try:
            vm = parse_showvminfo(result.get("stdout", ""), configured_os)
        except Exception as exc:  # pragma: no cover - parser defensivo
            return {
                "ok": False,
                "fatal": True,
                "result": vbox_error(
                    "VBOX_ERROR",
                    f"No se pudo interpretar la salida de showvminfo: {exc}",
                    details={"reference": ref},
                    next_actions=["Revisa la versión de VirtualBox."],
                ),
            }
        return {"ok": True, "vm": vm, "result": result}

    if result.get("error") in ("VBOX_NOT_FOUND", "TIMEOUT"):
        return {"ok": False, "fatal": True, "result": result}
    if _looks_like_machine_not_found(_result_text(result)):
        return {"ok": False, "fatal": False, "result": result}
    return {"ok": False, "fatal": True, "result": result}


def _vm_not_found_error(
    machine: str,
    refs: dict[str, str],
    result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    available = ""
    machines, _warning = _machines_safe()
    if machines:
        available = ", ".join(sorted(machines))
    details: dict[str, Any] = {"machine": machine, "references": dict(refs)}
    if result is not None:
        details["return_code"] = result.get("return_code")
        details["vbox_error"] = (
            (result.get("details") or {}).get("vbox_error")
            if isinstance(result.get("details"), dict)
            else None
        )
    message = (
        f"La VM del alias '{machine}' no existe en VirtualBox "
        f"(referencias: {', '.join(f'{k}={v}' for k, v in refs.items()) or 'ninguna'})."
    )
    if available:
        message += f" Alias disponibles: {available}."
    return vbox_error(
        "VM_NOT_FOUND",
        message,
        details=details,
        next_actions=[
            "Ejecuta 'VBoxManage list vms' y corrige vbox_vm/vbox_uuid en config/machines.json.",
            "Usa un alias existente de machines.json.",
        ],
    )


def _vm_not_mapped_error(machine: str) -> dict[str, Any]:
    return vbox_error(
        "VM_NOT_MAPPED",
        f"El alias '{machine}' no declara 'vbox_vm' ni 'vbox_uuid' en "
        "config/machines.json; las tools de VirtualBox no pueden localizar la VM.",
        details={"machine": machine},
        next_actions=[
            "Añade 'vbox_vm' (nombre registrado) o 'vbox_uuid' a la entrada del alias.",
            "Para las tools SSH no es necesario: solo lo exigen las tools de VirtualBox.",
        ],
    )


def resolve_vm(
    machine: str,
    *,
    timeout: int = VBOX_INFO_TIMEOUT,
) -> dict[str, Any]:
    """
    Resuelve un alias de `machines.json` a una VM real de VirtualBox (§7.1).

    Precedencia: `vbox_uuid` > `vbox_vm`. Si ambos están configurados se
    verifican los dos; si apuntan a UUID distintos se devuelve `VM_AMBIGUOUS`
    y NO se continúa (fail-closed).

    Returns:
        Éxito:
            `{"ok": True, "machine", "ref", "reference_field", "config",
            "name", "uuid", "vm", "warnings"}`.
        Error: envelope del catálogo (`VM_NOT_FOUND`, `VM_NOT_MAPPED`,
        `VM_AMBIGUOUS`, `VBOX_ERROR`, `TIMEOUT`, `VBOX_NOT_FOUND`).
    """
    alias = str(machine or "").strip()
    if not alias:
        return vbox_error(
            "VM_NOT_FOUND",
            "El alias de máquina no puede estar vacío.",
            details={"machine": machine},
            next_actions=["Usa un alias de config/machines.json."],
        )

    machines, config_warning = _machines_safe()
    if config_warning:
        return vbox_error(
            "VM_NOT_FOUND",
            f"No se pudo resolver '{alias}': {config_warning}",
            details={"machine": alias},
            next_actions=[
                "Revisa config/machines.json (JSON válido y clave 'machines').",
            ],
        )
    entry = machines.get(alias)
    if not isinstance(entry, dict):
        return vbox_error(
            "VM_NOT_FOUND",
            f"Alias desconocido: '{alias}'. Disponibles: "
            f"{', '.join(sorted(machines)) or '(ninguno)'}.",
            details={"machine": alias, "available_machines": sorted(machines)},
            next_actions=["Usa un alias existente de config/machines.json."],
        )

    uuid_ref = str(entry.get("vbox_uuid") or "").strip()
    name_ref = str(entry.get("vbox_vm") or "").strip()
    reference, reference_field = get_vbox_reference(entry)
    if not reference:
        return _vm_not_mapped_error(alias)

    configured_os = entry.get("os") if entry.get("os") in ("windows", "linux") else None
    warnings: list[str] = []

    uuid_read = _read_vm(uuid_ref, configured_os, timeout) if uuid_ref else None
    name_read = _read_vm(name_ref, configured_os, timeout) if name_ref else None

    for read in (uuid_read, name_read):
        if read is not None and not read.get("ok") and read.get("fatal"):
            result = read.get("result", {})
            return result if result.get("error") else vbox_error(
                "VBOX_ERROR",
                "VBoxManage no pudo leer la información de la VM.",
                details={"machine": alias},
                next_actions=["Revisa details.vbox_error."],
            )

    if uuid_ref and name_ref:
        uuid_ok = bool(uuid_read and uuid_read.get("ok"))
        name_ok = bool(name_read and name_read.get("ok"))
        if uuid_ok and name_ok:
            uuid_value = str((uuid_read.get("vm") or {}).get("uuid") or "").casefold()
            name_uuid = str((name_read.get("vm") or {}).get("uuid") or "").casefold()
            if uuid_value and name_uuid and uuid_value != name_uuid:
                return vbox_error(
                    "VM_AMBIGUOUS",
                    f"El alias '{alias}' tiene vbox_uuid y vbox_vm apuntando a VMs "
                    "distintas. vbox_uuid tiene precedencia, pero la operación se "
                    "detiene para no actuar sobre la VM equivocada.",
                    details={
                        "machine": alias,
                        "vbox_uuid": uuid_ref,
                        "vbox_uuid_resolved": uuid_value,
                        "vbox_vm": name_ref,
                        "vbox_vm_resolved": name_uuid,
                        "warning": "Corrige vbox_vm o elimínalo: vbox_uuid gana.",
                    },
                    next_actions=[
                        "Corrige 'vbox_vm' en config/machines.json para que apunte a la misma VM que 'vbox_uuid'.",
                        "O elimina 'vbox_vm' y conserva solo 'vbox_uuid'.",
                    ],
                )
            chosen_read = uuid_read
        elif uuid_ok and not name_ok:
            warnings.append(
                "vbox_uuid tiene precedencia, pero vbox_vm no se pudo verificar; "
                "se usa el UUID configurado."
            )
            chosen_read = uuid_read
        elif name_ok and not uuid_ok:
            # vbox_uuid gana: si no existe, no se cae silenciosamente a vbox_vm.
            return vbox_error(
                "VM_NOT_FOUND",
                f"El 'vbox_uuid' del alias '{alias}' no existe en VirtualBox. "
                "vbox_uuid tiene precedencia sobre vbox_vm, así que no se usará "
                "la otra referencia.",
                details={
                    "machine": alias,
                    "vbox_uuid": uuid_ref,
                    "vbox_vm": name_ref,
                    "note": "Corrige o elimina vbox_uuid para usar vbox_vm.",
                },
                next_actions=[
                    "Corrige 'vbox_uuid' en config/machines.json.",
                    "O elimina 'vbox_uuid' y conserva solo 'vbox_vm'.",
                ],
            )
        else:
            return _vm_not_found_error(
                alias,
                {"vbox_uuid": uuid_ref, "vbox_vm": name_ref},
                (uuid_read or {}).get("result") if uuid_read else None,
            )
    else:
        read = uuid_read if uuid_ref else name_read
        if read is None or not read.get("ok"):
            refs = {"vbox_uuid": uuid_ref} if uuid_ref else {"vbox_vm": name_ref}
            return _vm_not_found_error(
                alias,
                refs,
                (read or {}).get("result") if read else None,
            )
        chosen_read = read

    vm = dict(chosen_read.get("vm") or {})
    if not vm.get("uuid") and uuid_ref:
        vm["uuid"] = uuid_ref
    if not vm.get("name") and name_ref:
        vm["name"] = name_ref

    return {
        "ok": True,
        "machine": alias,
        "ref": reference,
        "reference_field": reference_field,
        "config": entry,
        "name": vm.get("name"),
        "uuid": vm.get("uuid"),
        "vm": vm,
        "warnings": warnings,
    }


# =============================================================================
# ESTADO Y LISTADO
# =============================================================================

def get_vm_info(
    machine: str,
    *,
    timeout: int = VBOX_INFO_TIMEOUT,
) -> dict[str, Any]:
    """
    Implementación de `vbox_get_vm_info` (§10.2): info completa de una VM.

    Returns:
        `{"ok": True, "machine", "vm", "warnings"}` o envelope de error.
    """
    resolved = resolve_vm(machine, timeout=timeout)
    if not resolved.get("ok"):
        return resolved
    return {
        "ok": True,
        "machine": resolved["machine"],
        "vm": resolved["vm"],
        "warnings": list(resolved.get("warnings") or []),
    }


def get_vm_status(
    machine: str,
    *,
    timeout: int = VBOX_INFO_TIMEOUT,
) -> dict[str, Any]:
    """
    Implementación de `vbox_status` (§10.3): estado sin probar SSH.

    Calcula `next_actions` según el estado y la disponibilidad de GA.
    """
    resolved = resolve_vm(machine, timeout=timeout)
    if not resolved.get("ok"):
        return resolved
    vm = resolved["vm"]
    state = vm.get("state", "unknown")
    ga = vm.get("ga") or {"runlevel": None, "version": None}
    next_actions: list[str] = []
    if state in ("poweroff", "saved"):
        next_actions = ["vbox_start"]
    elif state == "paused":
        next_actions = ["vbox_stop(force=true)"]
    elif state == "running" and not vm.get("guestcontrol_ready"):
        next_actions = ["vm_probe"]
    return {
        "ok": True,
        "machine": resolved["machine"],
        "vm": vm.get("name"),
        "uuid": vm.get("uuid"),
        "state": state,
        "running": bool(vm.get("is_running")),
        "ostype": vm.get("ostype"),
        "os": vm.get("os"),
        "memory_mb": vm.get("memory_mb"),
        "cpus": vm.get("cpus"),
        "ga": ga,
        "next_actions": next_actions,
    }


def list_vms(
    include_details: bool = True,
    *,
    timeout: int = VBOX_LIST_TIMEOUT,
) -> dict[str, Any]:
    """
    Implementación de `vbox_list_vms` (§10.1).

    Si una VM falla al inspeccionarse se incluye con `state="unknown"` y un
    warning; nunca se aborta el listado completo por una VM.
    """
    vboxmanage = discover_vboxmanage()
    if not vboxmanage:
        return vbox_not_found_error()

    version: str | None = None
    warnings: list[str] = []
    version_result = run_vbox(["--version"], timeout=VBOX_INFO_TIMEOUT)
    if version_result.get("ok"):
        first_line = (version_result.get("stdout") or "").strip().splitlines()
        version = first_line[0].strip() if first_line else None
    else:
        warnings.append(
            f"No se pudo obtener la versión de VBoxManage: {version_result.get('message', 'error desconocido')}"
        )

    result = run_vbox(["list", "vms"], timeout=timeout)
    if not result.get("ok"):
        return result
    entries = parse_list_vms(result.get("stdout", ""))

    machines, config_warning = _machines_safe()
    if config_warning:
        warnings.append(config_warning)

    by_uuid: dict[str, list[str]] = {}
    by_name: dict[str, list[str]] = {}
    for alias, entry in machines.items():
        if not isinstance(entry, dict):
            continue
        uuid_value = str(entry.get("vbox_uuid") or "").strip().casefold()
        name_value = str(entry.get("vbox_vm") or "").strip()
        if uuid_value:
            by_uuid.setdefault(uuid_value, []).append(alias)
        if name_value:
            by_name.setdefault(name_value.casefold(), []).append(alias)

    vms: list[dict[str, Any]] = []
    for entry in entries:
        uuid_value = str(entry.get("uuid") or "").casefold()
        name_value = str(entry.get("name") or "")
        mapped = sorted(
            set(by_uuid.get(uuid_value, []))
            | set(by_name.get(name_value.casefold(), []))
        )
        item: dict[str, Any] = {
            "name": name_value,
            "uuid": uuid_value,
            "mapped_machines": mapped,
        }
        if not include_details:
            vms.append(item)
            continue

        configured_os: str | None = None
        for alias in mapped:
            candidate_os = (machines.get(alias) or {}).get("os")
            if candidate_os in ("windows", "linux"):
                configured_os = candidate_os
                break

        read = _read_vm(uuid_value, configured_os, VBOX_INFO_TIMEOUT)
        if read.get("ok"):
            vm = read["vm"]
            item.update(
                {
                    "state": vm.get("state"),
                    "ostype": vm.get("ostype"),
                    "os": vm.get("os"),
                    "memory_mb": vm.get("memory_mb"),
                    "cpus": vm.get("cpus"),
                    "ga": vm.get("ga"),
                }
            )
        else:
            failure = read.get("result") or {}
            reason = _clean(
                failure.get("message")
                or failure.get("error")
                or "error desconocido"
            )
            warning = (
                "No se pudo leer showvminfo para esta VM; se marca como "
                f"desconocida: {reason}"
            )
            item.update(
                {
                    "state": "unknown",
                    "ostype": None,
                    "os": "unknown",
                    "memory_mb": None,
                    "cpus": None,
                    "ga": {"runlevel": None, "version": None},
                    "warning": warning,
                }
            )
            warnings.append(
                f"No se pudo leer showvminfo de {name_value} ({uuid_value}): "
                f"{reason}"
            )
        vms.append(item)

    return {
        "ok": True,
        "vboxmanage": {"path": vboxmanage, "version": version},
        "count": len(vms),
        "vms": vms,
        "warnings": warnings,
    }


# =============================================================================
# CAPACIDADES DEL HOST
# =============================================================================

def _parse_system_properties(output: str) -> dict[str, str]:
    """Parsea `list systemproperties` (líneas `Clave: valor`)."""
    properties: dict[str, str] = {}
    for line in (output or "").splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        normalized = key.strip().lower().replace(" ", "_")
        if normalized:
            properties[normalized] = value.strip()
    return properties


def _parse_blocks(output: str) -> list[dict[str, str]]:
    """Parsea salidas de VBoxManage en bloques separados por línea vacía."""
    blocks: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in (output or "").splitlines():
        if not line.strip():
            if current:
                blocks.append(current)
                current = {}
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        normalized = key.strip().lower().replace(" ", "_")
        current[normalized] = value.strip()
    if current:
        blocks.append(current)
    return blocks


def _resolve_ga_iso(
    vboxmanage: str,
    system_properties: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Localiza la ISO de Guest Additions y devuelve path/exists/size_bytes."""
    properties = system_properties or {}
    configured = str(
        properties.get("default_guest_additions_iso") or ""
    ).strip().strip('"')
    candidate: Path | None = None
    if configured and configured.casefold() not in ("disabled", "none", "n/a"):
        candidate = Path(configured)
    fallback = Path(vboxmanage).parent / "VBoxGuestAdditions.iso"
    if candidate is None or not candidate.is_file():
        candidate = fallback
    exists = False
    size_bytes: int | None = None
    try:
        exists = candidate.is_file()
        if exists:
            size_bytes = candidate.stat().st_size
    except OSError:
        exists = False
        size_bytes = None
    return {
        "path": str(candidate),
        "exists": exists,
        "size_bytes": size_bytes,
    }


def get_capabilities() -> dict[str, Any]:
    """
    Implementación de `vbox_capabilities` (§10.4).

    Si VBoxManage no existe devuelve `supported=false` sin lanzar.
    """
    vboxmanage = discover_vboxmanage()
    if not vboxmanage:
        envelope = vbox_not_found_error()
        return {
            "ok": True,
            "supported": False,
            "host_os": HOST_OS,
            "vboxmanage": {"path": None, "version": None},
            "default_machine_folder": None,
            "ga_iso": {"path": None, "exists": False, "size_bytes": None},
            "hostonly_adapters": [],
            "natnets": [],
            "warnings": [envelope["message"]],
            "next_actions": envelope["next_actions"],
        }

    warnings: list[str] = []
    version: str | None = None
    version_result = run_vbox(["--version"], timeout=VBOX_INFO_TIMEOUT)
    if version_result.get("ok"):
        lines = (version_result.get("stdout") or "").strip().splitlines()
        version = lines[0].strip() if lines else None
    else:
        warnings.append(
            f"No se pudo obtener la versión de VBoxManage: {version_result.get('message', 'error desconocido')}"
        )

    properties: dict[str, str] = {}
    properties_result = run_vbox(["list", "systemproperties"], timeout=VBOX_INFO_TIMEOUT)
    if properties_result.get("ok"):
        properties = _parse_system_properties(properties_result.get("stdout", ""))
    else:
        warnings.append(
            "No se pudieron leer las propiedades del sistema de VirtualBox; "
            "se usará la ruta de la ISO junto a VBoxManage."
        )

    hostonly: list[dict[str, Any]] = []
    hostonly_result = run_vbox(["list", "hostonlyifs"], timeout=VBOX_INFO_TIMEOUT)
    if hostonly_result.get("ok"):
        for block in _parse_blocks(hostonly_result.get("stdout", "")):
            if not block.get("name"):
                continue
            hostonly.append(
                {
                    "name": block.get("name"),
                    "ip": block.get("ipaddress"),
                    "netmask": block.get("networkmask"),
                    "status": block.get("status"),
                    "guid": block.get("guid"),
                }
            )
    else:
        warnings.append("No se pudieron listar las interfaces host-only.")

    natnets: list[dict[str, str]] = []
    natnets_result = run_vbox(["list", "natnets"], timeout=VBOX_INFO_TIMEOUT)
    if natnets_result.get("ok"):
        natnets = _parse_blocks(natnets_result.get("stdout", ""))
    else:
        warnings.append("No se pudieron listar las redes NAT.")

    return {
        "ok": True,
        "supported": True,
        "host_os": HOST_OS,
        "vboxmanage": {"path": vboxmanage, "version": version},
        "default_machine_folder": properties.get("default_machine_folder"),
        "ga_iso": _resolve_ga_iso(vboxmanage, properties),
        "hostonly_adapters": hostonly,
        "natnets": natnets,
        "warnings": warnings,
    }


# =============================================================================
# MEDIOS DE GUEST ADDITIONS (§10.15)
# =============================================================================

def _controller_kind(name: str, controller_type: str) -> str | None:
    """Clasifica un controlador como `ide`, `sata` o None (no DVD útil)."""
    name_lower = (name or "").casefold()
    type_lower = (controller_type or "").casefold()
    if "sata" in name_lower or "sata" in type_lower or "ahci" in type_lower:
        return "sata"
    if (
        "ide" in name_lower
        or "ide" in type_lower
        or any(marker in type_lower for marker in ("piix", "ich", "ata"))
    ):
        return "ide"
    return None


def _attachment_map(raw: dict[str, str]) -> dict[str, str]:
    """Mapa clave de attachment en minúsculas -> valor."""
    return {key.casefold(): value for key, value in raw.items()}


def find_free_dvd_slot(
    raw: dict[str, str] | str,
) -> dict[str, Any] | None:
    """
    Busca un slot libre explícito (`none`/`emptydrive`) en IDE/SATA.

    Prefiere un dispositivo DVD ya existente (`emptydrive`), luego un slot
    `none`. No inventa puertos no declarados por VBoxManage. Devuelve
    `{"controller", "controller_type", "port", "device"}` o None.
    """
    if isinstance(raw, str):
        raw = parse_machinereadable(raw)
    attachments = _attachment_map(raw)
    candidates: list[tuple[tuple[int, int, int, int, int], dict[str, Any]]] = []

    for controller in _storage_controllers(raw):
        name = str(controller.get("name") or "")
        kind = _controller_kind(name, str(controller.get("type") or ""))
        if kind is None:
            continue
        port_count = controller.get("port_count")
        if kind == "ide":
            max_ports = 2
        else:
            max_ports = 30
        if isinstance(port_count, int) and 1 <= port_count <= max_ports:
            max_ports = port_count
        device_count = 2 if kind == "ide" else 1

        for port in range(max_ports):
            for device in range(device_count):
                key = f"{name}-{port}-{device}".casefold()
                value = attachments.get(key)
                lowered = (value or "").casefold()
                if value is None:
                    continue
                if lowered == "emptydrive":
                    state_priority = 0
                elif lowered == "none":
                    state_priority = 1
                else:
                    continue
                kind_priority = 0 if kind == "ide" else 1
                score = (
                    state_priority,
                    kind_priority,
                    int(controller.get("index") or 0),
                    port,
                    device,
                )
                candidates.append(
                    (
                        score,
                        {
                            "controller": name,
                            "controller_type": controller.get("type"),
                            "port": port,
                            "device": device,
                        },
                    )
                )

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    return candidates[0][1]


def find_ga_iso_slot(
    raw: dict[str, str] | str,
    iso_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Devuelve el slot DVD que ya tiene montada la ISO de Guest Additions."""
    if isinstance(raw, str):
        raw = parse_machinereadable(raw)
    target_name = (
        Path(str(iso_path)).name.casefold() if iso_path else "vboxguestadditions.iso"
    )
    for item in parse_storage_attachments(raw, include_empty=True):
        medium = str(item.get("medium") or "")
        lowered = medium.casefold()
        if lowered in ("", "none", "emptydrive"):
            continue
        if lowered == "additions" or Path(medium).name.casefold() == target_name:
            return {
                "controller": item["controller"],
                "controller_type": item["controller_type"],
                "port": item["port"],
                "device": item["device"],
                "medium": medium,
            }
    return None


def guest_additions_media(
    machine: str,
    action: str = "mount",
    *,
    timeout: int = VBOX_GA_MEDIA_TIMEOUT,
    lock_timeout: float = VBOX_LOCK_TIMEOUT,
) -> dict[str, Any]:
    """
    Implementación de `vbox_guest_additions_media` (§10.15) sin el gate L1.

    Monta la ISO de GA con `--medium=additions` o la desmonta con
    `--medium=emptydrive`, siempre mediante `storageattach`. Exige que la VM
    esté apagada o guardada (GA-12).

    Args:
        machine: Alias de machines.json.
        action: `mount` o `unmount`.
        timeout: Timeout de cada VBoxManage.
        lock_timeout: Espera máxima del lock de la VM.

    Returns:
        Envelope con `mounted`, `already_mounted`/`already_unmounted`, slot e
        `iso_path`; o error del catálogo (`VM_MUST_BE_OFF`, `GA_ISO_NOT_FOUND`,
        `NO_DVD_SLOT`, `VM_BUSY`, `VBOX_ERROR`, `TIMEOUT`).
    """
    if action not in ("mount", "unmount"):
        raise ValueError("action debe ser 'mount' o 'unmount'.")
    resolved = resolve_vm(machine, timeout=timeout)
    if not resolved.get("ok"):
        return resolved
    vm = resolved["vm"]
    state = vm.get("state")
    if state not in ("poweroff", "saved"):
        return vbox_error(
            "VM_MUST_BE_OFF",
            f"La VM '{machine}' está en estado '{state}'; los medios de Guest "
            "Additions solo se montan/desmontan con la VM apagada o guardada.",
            details={"machine": machine, "state": state},
            next_actions=[
                f"vbox_stop(machine='{machine}')",
                "vbox_guest_additions_media(action='mount')",
                "vbox_start(machine='" + machine + "')",
            ],
        )

    vboxmanage = discover_vboxmanage()
    if not vboxmanage:
        return vbox_not_found_error()
    properties_result = run_vbox(
        ["list", "systemproperties"], timeout=min(timeout, VBOX_INFO_TIMEOUT)
    )
    properties = (
        _parse_system_properties(properties_result.get("stdout", ""))
        if properties_result.get("ok")
        else {}
    )
    iso = _resolve_ga_iso(vboxmanage, properties)
    if not iso.get("exists"):
        return vbox_error(
            "GA_ISO_NOT_FOUND",
            "No se encontró la ISO de Guest Additions. Instala VirtualBox con "
            "la ISO de GA o revisa 'Default Guest Additions ISO'.",
            details={"iso_path": iso.get("path")},
            next_actions=[
                "Instala VirtualBox completo (incluye VBoxGuestAdditions.iso).",
                "Comprueba el valor 'Default Guest Additions ISO' con "
                "'VBoxManage list systemproperties'.",
            ],
        )

    ref = resolved["ref"]
    raw_result = run_vbox(
        ["showvminfo", ref, "--machinereadable"], timeout=timeout
    )
    if not raw_result.get("ok"):
        return raw_result
    raw = parse_machinereadable(raw_result.get("stdout", ""))

    if action == "mount":
        mounted_slot = find_ga_iso_slot(raw, iso.get("path"))
        if mounted_slot:
            return {
                "ok": True,
                "machine": resolved["machine"],
                "mounted": True,
                "already_mounted": True,
                "iso_path": iso.get("path"),
                "storagectl": mounted_slot["controller"],
                "port": mounted_slot["port"],
                "device": mounted_slot["device"],
                "guest_hint": (
                    "Linux: /dev/sr0; Windows: letra asignada al arrancar"
                ),
            }
        slot = find_free_dvd_slot(raw)
        if not slot:
            return vbox_error(
                "NO_DVD_SLOT",
                f"La VM '{machine}' no tiene un slot DVD libre en controladores "
                "IDE/SATA.",
                details={"machine": machine},
                next_actions=[
                    "Añade un controlador IDE/SATA con un dispositivo DVD o libera un slot ocupado.",
                ],
            )
        args = [
            "storageattach",
            ref,
            f"--storagectl={slot['controller']}",
            f"--port={slot['port']}",
            f"--device={slot['device']}",
            "--type=dvddrive",
            "--medium=additions",
        ]
        result = run_vbox_locked(
            resolved["machine"],
            "storageattach",
            args,
            timeout=timeout,
            lock_timeout=lock_timeout,
        )
        if not result.get("ok"):
            return result
        return {
            "ok": True,
            "machine": resolved["machine"],
            "mounted": True,
            "already_mounted": False,
            "iso_path": iso.get("path"),
            "storagectl": slot["controller"],
            "port": slot["port"],
            "device": slot["device"],
            "guest_hint": "Linux: /dev/sr0; Windows: letra asignada al arrancar",
        }

    mounted_slot = find_ga_iso_slot(raw, iso.get("path"))
    if not mounted_slot:
        return {
            "ok": True,
            "machine": resolved["machine"],
            "mounted": False,
            "already_unmounted": True,
            "iso_path": iso.get("path"),
            "storagectl": None,
            "port": None,
            "device": None,
            "guest_hint": "Linux: /dev/sr0; Windows: letra asignada al arrancar",
        }
    args = [
        "storageattach",
        ref,
        f"--storagectl={mounted_slot['controller']}",
        f"--port={mounted_slot['port']}",
        f"--device={mounted_slot['device']}",
        "--type=dvddrive",
        "--medium=emptydrive",
    ]
    result = run_vbox_locked(
        resolved["machine"],
        "storageattach",
        args,
        timeout=timeout,
        lock_timeout=lock_timeout,
    )
    if not result.get("ok"):
        return result
    return {
        "ok": True,
        "machine": resolved["machine"],
        "mounted": False,
        "already_unmounted": False,
        "iso_path": iso.get("path"),
        "storagectl": mounted_slot["controller"],
        "port": mounted_slot["port"],
        "device": mounted_slot["device"],
        "guest_hint": "Linux: /dev/sr0; Windows: letra asignada al arrancar",
    }


# =============================================================================
# CAPTURA DE PANTALLA (§10.6)
# =============================================================================

def validate_screenshot_name(output_name: str) -> str:
    """
    Valida `^[A-Za-z0-9._-]{1,80}\\.png$` (SEC-09).

    Raises:
        ValueError: Si el nombre no cumple el patrón.
    """
    value = "" if output_name is None else str(output_name)
    if not SCREENSHOT_NAME_RE.fullmatch(value):
        raise ValueError(
            f"Nombre de captura no válido: {value!r}. Debe cumplir "
            "^[A-Za-z0-9._-]{1,80}\\.png$ (por ejemplo 'ubuntu-vm-20261118T120000Z.png')."
        )
    return value


def default_screenshot_name(machine: str) -> str:
    """Genera `f"{machine}-{UTC:%Y%m%dT%H%M%SZ}.png"` con nombre seguro."""
    slug = re.sub(r"[^A-Za-z0-9._-]", "_", str(machine or "vm"))[:50]
    slug = slug.strip("._-") or "vm"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{slug}-{stamp}.png"


def inspect_png(path: str | Path) -> dict[str, Any]:
    """
    Verifica firma PNG e IHDR (ancho/alto) sin Pillow.

    Returns:
        `{"valid": bool, "width": int|None, "height": int|None,
        "size_bytes": int|None, "error": str|None}`.
    """
    candidate = Path(path)
    info: dict[str, Any] = {
        "valid": False,
        "width": None,
        "height": None,
        "size_bytes": None,
        "error": None,
    }
    try:
        info["size_bytes"] = candidate.stat().st_size
        with candidate.open("rb") as handle:
            header = handle.read(24)
    except OSError as exc:
        info["error"] = f"No se pudo leer el archivo: {exc}"
        return info
    if len(header) < 24 or not header.startswith(_PNG_SIGNATURE):
        info["error"] = "Firma PNG inválida."
        return info
    if header[12:16] != b"IHDR":
        info["error"] = "No se encontró el bloque IHDR."
        return info
    width, height = struct.unpack(">II", header[16:24])
    if width <= 0 or height <= 0:
        info["error"] = "Dimensiones PNG inválidas."
        return info
    info.update({"valid": True, "width": width, "height": height})
    return info


def capture_screenshot(
    machine: str,
    output_path: str | Path,
    *,
    timeout: int = VBOX_SCREENSHOT_TIMEOUT,
) -> dict[str, Any]:
    """
    Implementación de `vbox_screenshot` (§10.6) sin el gate L1.

    El llamador DEBE haber confinado `output_path` con
    `core.paths.confine_local_path(..., for_write=True)`. Este helper no crea
    directorios ni sobrescribe archivos existentes.

    Returns:
        `{"ok": True, "machine", "path", "relative_path", "size_bytes",
        "width", "height"}` o error (`VM_NOT_RUNNING`, `SCREENSHOT_FAILED`,
        `SCREENSHOT_INVALID`, `PATH_REJECTED`).
    """
    resolved = resolve_vm(machine, timeout=timeout)
    if not resolved.get("ok"):
        return resolved
    vm = resolved["vm"]
    if vm.get("state") != "running":
        return vbox_error(
            "VM_NOT_RUNNING",
            f"La VM '{machine}' está en estado '{vm.get('state')}'; la captura "
            "requiere que esté encendida.",
            details={"machine": machine, "state": vm.get("state")},
            next_actions=[f"vbox_start(machine='{machine}')"],
        )

    target = Path(output_path).expanduser()
    try:
        target = target.resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        return vbox_error(
            "PATH_REJECTED",
            f"No se pudo resolver la ruta de captura: {exc}",
            details={"machine": machine},
            next_actions=["Usa una ruta dentro de logs/evidence."],
        )
    try:
        validate_screenshot_name(target.name)
    except ValueError as exc:
        return vbox_error(
            "PATH_REJECTED",
            str(exc),
            details={"machine": machine},
            next_actions=["Usa un nombre .png válido."],
        )
    if target.exists():
        return vbox_error(
            "PATH_REJECTED",
            f"El archivo ya existe: {target}. La captura nunca sobrescribe.",
            details={"machine": machine, "path": str(target)},
            next_actions=["Elige otro output_name."],
        )

    result = run_vbox(
        ["controlvm", resolved["ref"], "screenshotpng", str(target)],
        timeout=timeout,
    )
    if not result.get("ok"):
        message = "No se pudo capturar la pantalla de la VM."
        if result.get("message"):
            message += f" {result['message']}"
        envelope = vbox_error(
            "SCREENSHOT_FAILED",
            message,
            details={
                "machine": machine,
                "path": str(target),
                "vbox_error": (
                    (result.get("details") or {}).get("vbox_error")
                    if isinstance(result.get("details"), dict)
                    else None
                ),
            },
            next_actions=[
                "Verifica que la VM esté encendida y con sesión gráfica.",
                "Comprueba la ruta de salida y los permisos del directorio.",
            ],
        )
        envelope.update(
            {
                "return_code": result.get("return_code"),
                "stdout": result.get("stdout", ""),
                "stderr": result.get("stderr", ""),
            }
        )
        return envelope

    info = inspect_png(target)
    if not info.get("valid"):
        return vbox_error(
            "SCREENSHOT_INVALID",
            f"El archivo generado no es un PNG válido: {info.get('error')}",
            details={"machine": machine, "path": str(target)},
            next_actions=["Revisa el archivo generado o reintenta la captura."],
        )
    relative_path: str | None = None
    try:
        relative_path = target.relative_to(DEFAULT_DOWNLOAD_ROOT.resolve()).as_posix()
    except (OSError, RuntimeError, ValueError):
        pass

    return {
        "ok": True,
        "machine": resolved["machine"],
        "path": str(target),
        "relative_path": relative_path,
        "size_bytes": info.get("size_bytes"),
        "width": info.get("width"),
        "height": info.get("height"),
    }
