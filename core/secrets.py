"""
core/secrets.py - Secretos efímeros para VBoxManage `guestcontrol`.

Reglas de la especificación (§9.3, P-03, GC-03):

- `password_b64` se decodifica SOLO en memoria con
  `core.validators.validate_password_b64`.
- El archivo temporal de password vive bajo `%TEMP%`/`/tmp`, tiene permisos
  `0600` en POSIX y ACL restringida al usuario actual en Windows.
- El archivo se borra SIEMPRE en `finally`, tanto en éxito como en error.
- Ningún secreto se registra en logs. La redacción final usa
  `core.audit.sanitize_text`.

Este módulo NO conoce `VBoxManage` ni construye argv; solo prepara el archivo
que el canal `guestcontrol` pasará a `--passwordfile`.
"""

from __future__ import annotations

import getpass
import logging
import os
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .audit import sanitize_text
from .config import IS_WINDOWS
from .validators import validate_password_b64


logger = logging.getLogger(__name__)


class SecretFileError(RuntimeError):
    """No se pudo crear o proteger el archivo temporal de password."""


def decode_password_b64(password_b64: str, min_length: int = 8) -> str:
    """
    Decodifica `password_b64` a texto SOLO en memoria.

    Args:
        password_b64: Secreto en base64 (UTF-8) enviado por el llamante.
        min_length: Longitud mínima del secreto decodificado.

    Returns:
        El secreto en claro. NUNCA debe loguearse ni devolverse al modelo.

    Raises:
        ValueError: Si el base64 es inválido, no es UTF-8 o es demasiado corto.
    """
    return validate_password_b64(password_b64, min_length=min_length)


def _current_windows_principal() -> str | None:
    """Usuario actual en formato `DOMINIO\\usuario` para `icacls`."""
    try:
        user = getpass.getuser()
    except Exception:  # pragma: no cover - depende del entorno
        user = os.environ.get("USERNAME", "")
    user = str(user or "").strip()
    if not user:
        return None
    if "\\" in user:
        return user
    domain = os.environ.get("USERDOMAIN", "").strip()
    return f"{domain}\\{user}" if domain else user


def _secure_windows_acl(path: Path) -> None:
    """
    Restringe la ACL del temporal al usuario actual mediante `icacls`.

    Es best-effort: si `icacls` no está disponible o falla, se registra un
    warning SIN incluir el contenido del archivo. En POSIX esta función no se
    llama: allí manda `os.fchmod(0o600)`.
    """
    principal = _current_windows_principal()
    if not principal:
        logger.warning(
            "No se pudo determinar el usuario actual; no se pudo restringir la "
            "ACL del archivo temporal de password."
        )
        return
    command = [
        "icacls",
        str(path),
        "/inheritance:r",
        "/grant:r",
        f"{principal}:F",
    ]
    try:
        completed = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.warning(
            "No se pudo aplicar la ACL al archivo temporal de password: %s",
            type(exc).__name__,
        )
        return
    if completed.returncode != 0:
        logger.warning(
            "icacls devolvió %s al restringir la ACL del temporal de password: %s",
            completed.returncode,
            sanitize_text((completed.stderr or "").strip())[:300],
        )


def _apply_posix_permissions(fd: int, path: Path) -> None:
    """Aplica 0600 de forma obligatoria en POSIX."""
    try:
        os.fchmod(fd, 0o600)
        return
    except (AttributeError, OSError):
        pass
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        raise SecretFileError(
            f"No se pudieron aplicar permisos 0600 al archivo temporal de "
            f"password: {exc}"
        ) from exc


def _create_private_file(secret: str) -> Path:
    """Crea el temporal 0600/ACL y escribe el secreto, limpiando si falla."""
    fd, raw_path = tempfile.mkstemp(prefix="mcp_vbox_pw_", suffix=".tmp")
    path = Path(raw_path)
    try:
        if IS_WINDOWS:
            # mkstemp ya crea el archivo; primero escribimos y luego aplicamos
            # la ACL para no dejar una ventana con herencia del perfil.
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
                handle.write(secret)
                handle.flush()
            _secure_windows_acl(path)
        else:
            _apply_posix_permissions(fd, path)
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
                handle.write(secret)
                handle.flush()
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return path


def _delete_private_file(path: Path) -> None:
    """Borra el temporal en `finally`; un fallo no oculta el resultado."""
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        logger.warning(
            "No se pudo borrar el archivo temporal de password (se reintentará "
            "con el recolector del sistema): %s",
            type(exc).__name__,
        )


@contextmanager
def password_file(secret: str) -> Iterator[Path]:
    """
    Context manager que materializa un secreto ya decodificado en un temporal.

    Garantiza el borrado en `finally`. El llamador NO debe copiar el secreto
    fuera de este alcance ni incluirlo en mensajes/argv.

    Args:
        secret: Password en claro (solo en memoria).

    Yields:
        Ruta absoluta del archivo temporal.

    Raises:
        ValueError: Si el secreto no es una cadena no vacía.
        SecretFileError: Si no se puede crear o proteger el archivo.
    """
    if not isinstance(secret, str) or not secret:
        raise ValueError("La password no puede estar vacía.")
    path = _create_private_file(secret)
    try:
        yield path
    finally:
        _delete_private_file(path)


@contextmanager
def password_file_from_b64(
    password_b64: str,
    min_length: int = 8,
) -> Iterator[Path]:
    """
    Decodifica `password_b64` y lo entrega como archivo temporal `0600`.

    Args:
        password_b64: Secreto en base64 UTF-8.
        min_length: Longitud mínima exigida por `validate_password_b64`.

    Yields:
        Ruta absoluta del archivo temporal.

    Raises:
        ValueError: Si `password_b64` es inválido.
        SecretFileError: Si no se puede crear o proteger el archivo.
    """
    secret = decode_password_b64(password_b64, min_length=min_length)
    with password_file(secret) as path:
        yield path


def sanitize_output(text: str, *secrets: str) -> str:
    """
    Redacta secretos conocidos y luego aplica `core.audit.sanitize_text`.

    Úsala en stdout/stderr y mensajes antes de devolverlos al agente. Sustituye
    primero las apariciones literales de cada secreto (aunque no vengan
    precedidas de una clave `password=`) y después aplica el redactor central.

    Args:
        text: Texto a redactar.
        *secrets: Secretos conocidos que deben desaparecer sí o sí.

    Returns:
        Texto sin secretos.
    """
    result = "" if text is None else str(text)
    known = sorted(
        (secret for secret in secrets if isinstance(secret, str) and secret),
        key=len,
        reverse=True,
    )
    for secret in known:
        result = result.replace(secret, "***")
    return sanitize_text(result)


# Alias descriptivo para importadores que prefieran el nombre explícito.
redact_secrets = sanitize_output


def harden_file_permissions(path: str | Path) -> None:
    """
    Refuerza permisos de un archivo ya existente (0600 o ACL del usuario).

    Se expone para que otros módulos puedan proteger archivos temporales que
    no gestiona este módulo (por ejemplo, scripts subidos al guest no aplican:
    aquí solo se trata el host).

    Args:
        path: Archivo local a proteger.
    """
    candidate = Path(path)
    if IS_WINDOWS:
        _secure_windows_acl(candidate)
        return
    try:
        os.chmod(candidate, stat.S_IRUSR | stat.S_IWUSR)
    except OSError as exc:
        logger.warning(
            "No se pudieron reforzar los permisos de %s: %s",
            candidate.name,
            type(exc).__name__,
        )
