"""
core/ssh.py - Executor SSH cross-platform.

Detecta el sistema operativo del host y usa los binarios correctos:
- Windows: ssh.exe, scp.exe, ping.exe
- Linux/macOS: ssh, scp, ping
"""

import platform
import shutil
import subprocess
from typing import Any

from .config import (
    SSH_CONNECT_TIMEOUT,
    SSH_TEST_TIMEOUT,
    SSH_PING_TIMEOUT,
    SSH_TIMEOUT_DEFAULT,
    SCP_TIMEOUT,
    IS_WINDOWS,
)


# =============================================================================
# DETECCIÓN DE BINARIOS
# =============================================================================

def _find_binary(name_windows: str, name_unix: str) -> str:
    """
    Localiza el binario de la plataforma o falla con un mensaje accionable.

    Antes devolvía el nombre desnudo ("ssh.exe") cuando shutil.which() fallaba,
    delegando la resolución al PATH de cada subprocess: el fallo aparecía mucho
    después, como un FileNotFoundError genérico ("Ejecutable no encontrado.
    Verifica PATH.") sin decir qué faltaba ni cómo instalarlo.

    Args:
        name_windows: Nombre del ejecutable en Windows (con o sin .exe).
        name_unix: Nombre del ejecutable en Linux/macOS.

    Returns:
        Ruta absoluta al ejecutable encontrado.

    Raises:
        RuntimeError: si el ejecutable no está en el PATH.

    Nota de diseño (Fase 5): esta función se ejecuta a NIVEL DE MÓDULO
    (SSH_BINARY/SCP_BINARY/PING_BINARY), así que un fallo impide importar
    core.ssh y, con él, todo el servidor MCP. Es deliberado: sin OpenSSH no
    existe ninguna herramienta funcional, y un arranque ruidoso con
    instrucciones es mejor que un fallo difuso en la primera conexión.
    Verificado en la máquina de desarrollo: shutil.which() resuelve los tres
    binarios (`C:\\Windows\\System32\\OpenSSH\\ssh.exe`, etc.).
    """
    candidates = (name_windows, name_unix) if IS_WINDOWS else (name_unix,)
    for name in candidates:
        path = shutil.which(name)
        if path:
            return path
    wanted = " o ".join(repr(name) for name in candidates)
    raise RuntimeError(
        f"No se encontró el ejecutable de OpenSSH ({wanted}) en el PATH del sistema.\n"
        "Instala el cliente OpenSSH:\n"
        "  - Windows: Configuración > Aplicaciones > Componentes opcionales > "
        "Agregar > 'Cliente OpenSSH' (o 'Optional Features' > OpenSSH Client).\n"
        "  - Linux: 'apt install openssh-client' / 'dnf install openssh-clients'.\n"
        "Comprueba con 'where ssh' (Windows) o 'command -v ssh' (Linux) y reinicia "
        "el servidor MCP."
    )


SSH_BINARY = _find_binary("ssh.exe", "ssh")
SCP_BINARY = _find_binary("scp.exe", "scp")
PING_BINARY = _find_binary("ping.exe", "ping")


# =============================================================================
# CONSTRUCCIÓN DE COMANDOS
# =============================================================================

def _assert_safe_host(host: Any, field: str = "ssh_host") -> str:
    """
    Valida un host/hostname destined a ser argumento de ssh/scp/ping.

    Sin este control, un valor que empieza por '-' lo consume la herramienta
    como OPCIÓN y no como destino: en ssh, '-oProxyCommand=...' ejecuta un
    comando local; en ping de Windows, '-t <archivo>' escribe un archivo.
    El destino va SIEMPRE como último elemento de argv, así que un '-t' colado
    se interpretaría como opción y el proceso podría no terminar nunca.

    Args:
        host: Valor a validar.
        field: Nombre del campo para el mensaje de error (ssh_host/hostname).

    Returns:
        El host normalizado a str (sin espacios en los extremos), listo para usar.

    Raises:
        ValueError: si está vacío o empieza por '-'.
    """
    value = "" if host is None else str(host).strip()
    if not value:
        raise ValueError(f"{field} no puede estar vacío.")
    if value.startswith("-"):
        raise ValueError(
            f"{field} inválido: {host!r}. Un host que empieza por '-' sería "
            "interpretado como una opción del cliente (ssh/scp/ping), no como destino."
        )
    return value


def validate_host_arg(host: Any, field: str = "ssh_host") -> str:
    """
    Valida un host destined a un argv de ssh/scp/ping construido A MANO.

    Los builders de este módulo (build_ssh_args, build_scp_args,
    build_ping_args) ya validan su destino con _assert_safe_host. Faltaba una
    vía PÚBLICA para el caso en que la tool compone el argv por su cuenta
    (p. ej. `ssh -G <host>` en tools/connectivity.py): sin ella, un host que
    empieza por '-' se colaba en argv sin pasar por el control y lo consumía
    el cliente como opción ('-oProxyCommand=...' ejecuta un comando local).

    Es un wrapper delgado: NO cambia el comportamiento de ningún builder ni
    de _assert_safe_host, solo expone el mismo control fuera del módulo.

    Args:
        host: Valor a validar.
        field: Nombre del campo para el mensaje de error (ssh_host/hostname).

    Returns:
        El host normalizado a str (sin espacios en los extremos), apto para
        ser el último elemento de argv.

    Raises:
        ValueError: si está vacío o empieza por '-'.
    """
    return _assert_safe_host(host, field)


def build_ssh_args(
    host: str,
    command: str,
    *,
    connect_timeout: int = SSH_CONNECT_TIMEOUT,
    extra_options: dict[str, str] | None = None,
) -> list[str]:
    """
    Construye argumentos para ssh.exe/ssh.

    Args:
        host: Alias SSH o user@hostname.
        command: Comando a ejecutar en la VM remota.
        connect_timeout: Timeout de conexión en segundos.
        extra_options: Opciones SSH adicionales (-o key=value).

    Returns:
        Lista de argumentos para subprocess.run().

    Raises:
        ValueError: si `host` está vacío o empieza por '-' (inyección de
            opciones, p. ej. '-oProxyCommand=...').
    """
    safe_host = _assert_safe_host(host)
    args: list[str] = [
        SSH_BINARY,
        "-o", f"ConnectTimeout={connect_timeout}",
        "-o", "BatchMode=yes",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=3",
    ]
    if extra_options:
        for key, value in extra_options.items():
            args.extend(["-o", f"{key}={value}"])
    args.extend([safe_host, command])
    return args


def build_scp_args(
    host: str,
    source: str,
    destination: str,
    *,
    connect_timeout: int = SSH_CONNECT_TIMEOUT,
    direction: str = "upload",
) -> list[str]:
    """
    Construye argumentos para scp.exe/scp.

    Args:
        host: Alias SSH de la máquina destino.
        source: Ruta origen (local en upload, remota en download).
        destination: Ruta destino (remota en upload, local en download).
        connect_timeout: Timeout de conexión.
        direction: "upload" (local -> host:remote) o "download"
            (host:remote -> local).

    Returns:
        Lista de argumentos para subprocess.run().

    Raises:
        ValueError: si `direction` no es válida, o si `host` está vacío o
            empieza por '-' (inyección de opciones en ambas direcciones).
    """
    if direction not in ("upload", "download"):
        raise ValueError(
            f"direction debe ser 'upload' o 'download', recibido: {direction!r}."
        )
    safe_host = _assert_safe_host(host)
    if direction == "upload":
        remote = destination
        prefix = f"{safe_host}:"
        if remote.startswith(prefix):
            remote_part = remote[len(prefix):]
        else:
            remote_part = remote
        return [
            SCP_BINARY,
            "-o", f"ConnectTimeout={connect_timeout}",
            "-o", "BatchMode=yes",
            source,
            f"{safe_host}:{remote_part}",
        ]
    # download: source es remoto, destination es local.
    remote = source
    prefix = f"{safe_host}:"
    if remote.startswith(prefix):
        remote_part = remote[len(prefix):]
    else:
        remote_part = remote
    return [
        SCP_BINARY,
        "-o", f"ConnectTimeout={connect_timeout}",
        "-o", "BatchMode=yes",
        f"{safe_host}:{remote_part}",
        destination,
    ]


def build_ping_args(hostname: str) -> list[str]:
    """
    Construye argumentos para ping.

    Args:
        hostname: IP o hostname a hacer ping.

    Returns:
        Lista de argumentos para subprocess.run().

    Raises:
        ValueError: si `hostname` está vacío o empieza por '-' (en Windows
            '-t'/'-w'/'-4' son opciones de ping, no destinos; el destino va
            último en argv y un valor con guion se consumiría como opción).
    """
    target = _assert_safe_host(hostname, field="hostname")
    if IS_WINDOWS:
        return [PING_BINARY, "-n", "1", target]
    return [PING_BINARY, "-c", "1", target]


def scp_destination(host: str, remote_path: str) -> str:
    """Construye el destino SCP (host:path)."""
    return f"{host}:{remote_path}"


# =============================================================================
# EJECUCIÓN DE PROCESOS
# =============================================================================

def run_process(
    args: list[str],
    timeout: int = SSH_TIMEOUT_DEFAULT,
) -> dict[str, Any]:
    """
    Ejecuta un proceso externo con timeout y captura de salida.

    Args:
        args: Argumentos del comando.
        timeout: Timeout en segundos.

    Returns:
        Diccionario con ok, return_code, stdout, stderr, command.
    """
    try:
        completed = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return {
            "ok": completed.returncode == 0,
            "return_code": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "command": args,
        }

    except subprocess.TimeoutExpired as exc:
        return {
            "ok": False,
            "return_code": -1,
            "stdout": exc.stdout or "",
            "stderr": (
                (exc.stderr or "")
                + f"\nProceso excedió el timeout de {timeout} segundos."
            ),
            "command": args,
            "timeout": True,
        }

    except FileNotFoundError as exc:
        return {
            "ok": False,
            "return_code": -1,
            "stdout": "",
            "stderr": str(exc),
            "command": args,
            "error": "Ejecutable no encontrado. Verifica PATH.",
        }

    except Exception as exc:
        return {
            "ok": False,
            "return_code": -1,
            "stdout": "",
            "stderr": str(exc),
            "command": args,
            "error": type(exc).__name__,
        }


# =============================================================================
# DIAGNÓSTICO DE ERRORES SSH
# =============================================================================

SSH_ERROR_PATTERNS: dict[str, str] = {
    "Connection refused": "El host remoto está apagado o el servicio SSH no está ejecutándose.",
    "Connection closed by remote": "El host remoto cerró la conexión.",
    "No route to host": "Red inalcanzable. Verifica estado de la VM y red de VirtualBox.",
    "Permission denied": "Autenticación SSH fallida. Verifica la clave en authorized_keys.",
    "Host key verification failed": "La clave del host cambió. Elimina la clave antigua de known_hosts.",
    "Connection timed out": "No se puede alcanzar el host. Verifica IP, firewall y puerto SSH.",
    "No such host": "Resolución DNS fallida. Verifica hostname en la config SSH.",
    "ssh: connect to host": "Conexión fallida. Verifica que el host sea accesible.",
    "sudo: a password is required": "El comando requiere sudo sin contraseña. Configura NOPASSWD en sudoers.",
    "is not in the sudoers file": "El usuario no tiene permisos sudo. Agrégalo al grupo sudo o a sudoers.",
    "command not found": "Comando no encontrado en la VM. Verifica que esté instalado y en el PATH.",
}


def diagnose_ssh_error(stderr: str, return_code: int) -> str | None:
    """
    Analiza el stderr de SSH para errores conocidos.

    Args:
        stderr: Salida de error del proceso SSH.
        return_code: Código de retorno del proceso.

    Returns:
        Mensaje descriptivo del error o None si no se reconoce.
    """
    if not stderr:
        if return_code == 255:
            return "Error SSH genérico (código 255). Verifica conectividad y configuración."
        return None

    stderr_lower = stderr.lower()
    for pattern, hint in SSH_ERROR_PATTERNS.items():
        if pattern.lower() in stderr_lower:
            return hint

    if return_code == 255:
        return "Error SSH genérico (código 255). Verifica conectividad y configuración."

    return None


# =============================================================================
# UTILIDADES DE LIMPIEZA
# =============================================================================

def needs_sudo(os_type: str, requires_privilege: bool) -> bool:
    """
    Determina si un comando necesita prefijo sudo.

    Args:
        os_type: Tipo de SO ('windows' o 'linux').
        requires_privilege: True si el comando requiere privilegios.

    Returns:
        True solo cuando el SO es linux y se requieren privilegios.
    """
    if not requires_privilege:
        return False
    if not os_type:
        return False
    return str(os_type).strip().lower() == "linux"


def wrap_sudo(command: str, os_type: str, requires_privilege: bool) -> str:
    """
    Antepone 'sudo -n' al comando cuando corresponde.

    Args:
        command: Comando original a ejecutar.
        os_type: Tipo de SO ('windows' o 'linux').
        requires_privilege: True si el comando requiere privilegios.

    Returns:
        Comando con 'sudo -n ' antepuesto solo para linux+privilegiado,
        sin cambios en cualquier otro caso.
    """
    if needs_sudo(os_type, requires_privilege):
        return f"sudo -n {command}"
    return command


def clean_output(
    result: dict[str, Any],
    max_chars: int = 10000,
) -> dict[str, Any]:
    """
    Limita el tamaño de stdout y stderr en el resultado.

    Args:
        result: Diccionario resultado de run_process().
        max_chars: Máximo de caracteres por campo.

    Returns:
        Diccionario con salida limitada.
    """
    stdout = result.get("stdout", "")
    stderr = result.get("stderr", "")
    result["stdout"] = stdout[-max_chars:] if len(stdout) > max_chars else stdout
    result["stderr"] = stderr[-max_chars:] if len(stderr) > max_chars else stderr
    return result
