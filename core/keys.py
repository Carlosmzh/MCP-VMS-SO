"""
core/keys.py - Lectura y validación de claves públicas SSH del host.

La especificación (§9.5, SEC-10) limita este módulo a `~/.ssh/` y a cuatro
nombres concretos:

    id_ed25519.pub
    id_rsa.pub
    id_ecdsa.pub
    sk-ssh-ed25519@openssh.com.pub

Nunca se leen claves privadas. Si un `.pub` contiene el marcador
`PRIVATE KEY`, se rechaza. El fingerprint se calcula como
`SHA256:<base64 sin padding>` sobre el blob decodificado, igual que
`ssh-keygen -lf`.

El contenido completo de la clave NUNCA se registra en logs.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
from pathlib import Path
from typing import Any

from .audit import sanitize_text


logger = logging.getLogger(__name__)


PUBLIC_KEY_FILENAMES: tuple[str, ...] = (
    "id_ed25519.pub",
    "id_rsa.pub",
    "id_ecdsa.pub",
    "sk-ssh-ed25519@openssh.com.pub",
)

_ALLOWED_PREFIXES = ("ssh-", "ecdsa-", "sk-")
_PRIVATE_KEY_MARKER = "PRIVATE KEY"
_MAX_KEY_FILE_BYTES = 16 * 1024


def ssh_directory() -> Path:
    """Devuelve `~/.ssh` sin exigir que exista."""
    try:
        return Path.home() / ".ssh"
    except (RuntimeError, OSError):  # pragma: no cover - HOME roto
        return Path("~").expanduser() / ".ssh"


def _fingerprint_from_blob(blob: bytes) -> str:
    """SHA256 base64 sin padding sobre el blob SSH."""
    digest = hashlib.sha256(blob).digest()
    encoded = base64.b64encode(digest).decode("ascii").rstrip("=")
    return f"SHA256:{encoded}"


def public_key_fingerprint(public_key: str) -> str:
    """
    Calcula el fingerprint de una línea de clave pública.

    Args:
        public_key: Línea completa (`tipo blob [comentario]`).

    Returns:
        Fingerprint en formato `SHA256:...`.

    Raises:
        ValueError: Si la línea no tiene un blob base64 válido.
    """
    parts = str(public_key or "").strip().split()
    if len(parts) < 2:
        raise ValueError(
            "Clave pública inválida: falta el tipo o el blob base64."
        )
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Clave pública inválida: el blob no es base64 válido.") from None
    if not blob:
        raise ValueError("Clave pública inválida: el blob está vacío.")
    return _fingerprint_from_blob(blob)


def parse_public_key(
    text: str,
    *,
    path: str | Path | None = None,
) -> dict[str, Any]:
    """
    Valida el contenido de un archivo `.pub` y devuelve sus metadatos.

    Args:
        text: Contenido leído del archivo.
        path: Ruta de origen (informativa).

    Returns:
        `{"public_key", "path", "fingerprint", "type", "comment"}`.

    Raises:
        ValueError: Si está vacío, contiene `PRIVATE KEY`, no empieza por un
            prefijo permitido o el blob no es base64 válido.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Clave pública inválida: el archivo está vacío.")
    if _PRIVATE_KEY_MARKER in text.upper():
        raise ValueError(
            "Clave rechazada: el archivo contiene 'PRIVATE KEY'. Solo se aceptan "
            "claves públicas .pub."
        )

    line = next(
        (item.strip() for item in text.splitlines() if item.strip()),
        "",
    )
    if not line:
        raise ValueError("Clave pública inválida: no hay ninguna línea de clave.")

    parts = line.split()
    if len(parts) < 2:
        raise ValueError(
            "Clave pública inválida: formato esperado '<tipo> <blob-base64> [comentario]'."
        )
    key_type = parts[0]
    if not key_type.startswith(_ALLOWED_PREFIXES):
        raise ValueError(
            "Clave pública inválida: debe empezar por 'ssh-', 'ecdsa-' o 'sk-'."
        )
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Clave pública inválida: el blob no es base64 válido.") from None
    if not blob:
        raise ValueError("Clave pública inválida: el blob está vacío.")

    return {
        "public_key": line,
        "path": str(path) if path is not None else "",
        "fingerprint": _fingerprint_from_blob(blob),
        "type": key_type,
        "comment": " ".join(parts[2:]),
    }


def _assert_allowed_path(path: Path) -> Path:
    """Resuelve y confina una ruta a un `.pub` permitido dentro de ~/.ssh."""
    ssh_dir = ssh_directory().expanduser().resolve()
    try:
        resolved = path.expanduser().resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise ValueError(f"No se pudo resolver la ruta de la clave: {exc}") from exc
    if resolved.name not in PUBLIC_KEY_FILENAMES or resolved.suffix != ".pub":
        raise ValueError(
            "Solo se permiten claves públicas con estos nombres dentro de ~/.ssh: "
            f"{', '.join(PUBLIC_KEY_FILENAMES)}."
        )
    if resolved.parent != ssh_dir:
        raise ValueError(
            "La clave debe estar directamente en ~/.ssh; no se permiten rutas "
            "externas ni enlaces que salgan de ese directorio."
        )
    return resolved


def load_public_key(path: str | Path) -> dict[str, Any]:
    """
    Carga y valida una clave pública concreta de `~/.ssh`.

    Args:
        path: Ruta a uno de los `.pub` permitidos.

    Returns:
        Metadatos de `parse_public_key`.

    Raises:
        ValueError: Si la ruta no está permitida, no existe o el contenido es
            inválido.
    """
    candidate = _assert_allowed_path(Path(path))
    if not candidate.is_file():
        raise ValueError(f"La clave pública no existe o no es un archivo: {candidate.name}.")
    try:
        with candidate.open("r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(_MAX_KEY_FILE_BYTES)
    except OSError as exc:
        raise ValueError(f"No se pudo leer la clave pública {candidate.name}: {exc}") from exc
    return parse_public_key(text, path=candidate)


def find_public_keys() -> list[dict[str, Any]]:
    """
    Busca claves públicas válidas en `~/.ssh/` en el orden normativo.

    Solo considera los cuatro nombres permitidos y solo archivos `.pub`. Los
    archivos inválidos se omiten con un warning (sin registrar su contenido).

    Returns:
        Lista de claves con `public_key`, `path`, `fingerprint`, `type` y
        `comment`. Lista vacía si no hay ninguna.
    """
    ssh_dir = ssh_directory()
    try:
        if not ssh_dir.is_dir():
            return []
    except OSError:
        return []

    keys: list[dict[str, Any]] = []
    for filename in PUBLIC_KEY_FILENAMES:
        candidate = ssh_dir / filename
        try:
            if not candidate.is_file():
                continue
            keys.append(load_public_key(candidate))
        except (ValueError, OSError) as exc:
            logger.warning(
                "Clave pública omitida (%s): %s",
                filename,
                sanitize_text(str(exc))[:300],
            )
    return keys


def scan_public_keys() -> dict[str, Any]:
    """
    Variante diagnóstica de `find_public_keys`.

    Returns:
        `{"ok": True, "keys": [...], "warnings": [...]}`. Permite distinguir
        "no hay claves" de "hay archivos inválidos" sin lanzar.
    """
    ssh_dir = ssh_directory()
    keys: list[dict[str, Any]] = []
    warnings: list[str] = []
    try:
        if not ssh_dir.is_dir():
            return {"ok": True, "keys": keys, "warnings": warnings}
    except OSError as exc:
        warnings.append(f"No se pudo comprobar ~/.ssh: {exc}")
        return {"ok": True, "keys": keys, "warnings": warnings}

    for filename in PUBLIC_KEY_FILENAMES:
        candidate = ssh_dir / filename
        try:
            if not candidate.is_file():
                continue
            keys.append(load_public_key(candidate))
        except (ValueError, OSError) as exc:
            warnings.append(f"{filename}: {sanitize_text(str(exc))}")
    return {"ok": True, "keys": keys, "warnings": warnings}


def get_public_key(preferred_path: str | Path | None = None) -> dict[str, Any] | None:
    """
    Devuelve una clave pública: la preferida o la primera válida encontrada.

    Args:
        preferred_path: Ruta explícita a un `.pub` permitido. Si se omite, se
            usa el orden de `PUBLIC_KEY_FILENAMES`.

    Returns:
        Metadatos de la clave, o None si no hay ninguna disponible.

    Raises:
        ValueError: Si `preferred_path` no es una clave permitida o es inválida.
    """
    if preferred_path:
        return load_public_key(preferred_path)
    keys = find_public_keys()
    return keys[0] if keys else None
