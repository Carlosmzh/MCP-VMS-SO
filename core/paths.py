r"""
core/paths.py - Capa de confinamiento de rutas del sistema de archivos del HOST.

Este módulo es la única puerta de entrada permitida para que una herramienta
MCP toque el disco local. Las herramientas remotas (`scp`, `ssh`) no tienen
problema: el problema es la ruta que el agente elige en la máquina que ejecuta
el MCP. Sin esta capa, `download_file` podía escribir en cualquier ruta del
host y `upload_file` podía leer cualquier archivo (claves SSH, credenciales,
`NTUSER.DAT`...).

Idea central:
    Ninguna ruta entra sin pasar por `confine_local_path()`, que aplica una
    lista de comprobaciones en ORDEN FIJO. El orden importa: las comprobaciones
    baratas y textuales van primero (para no depender del sistema de archivos
    ni del CWD), y la comprobación estructural de "resolve + is_relative_to"
    va después, porque es la que colapsa los `..` antes de comparar.

Orden de las comprobaciones (ver los comentarios de cada bloque):
    1. Vacío / solo espacios.
    2. UNC (`\\servidor\recurso`, `//servidor/recurso`): `resolve()` NO detiene
       una redirección de red, así que hay que mirarla en el texto crudo.
    3. Unidad relativa (`C:foo`) y flujos alternativos de datos (ADS,
       `archivo.txt:oculto`). `pathlib` acepta `:` en un nombre en Windows, así
       que esto se hace con regex sobre los componentes, no con `pathlib`.
    4. Nombres de dispositivo reservados (CON, PRN, NUL, COM1-9, LPT1-9).
    5. RESOLVER Y CONFINAR: la barrera principal. `Path.resolve()` colapsa los
       `..` ANTES de comparar, que es lo que neutraliza
       `logs/evidence/../../opencode.json`.
    6. Lista negra del host (lectura y escritura): Windows, Program Files,
       AppData, `.ssh`/`.gnupg`/`.aws`/`.config`, Start Menu/Startup, etc.
       En lectura se añade una lista de nombres de credenciales (id_rsa,
       .env, credentials...) y de perfiles de navegador.
    7. Solo escritura: NO sobrescribir en silencio un archivo existente.
    8. Solo escritura: crear el directorio padre, DESPUÉS de 1-7. Nunca como
       efecto secundario de una llamada rechazada.

Excepción documentada en el paso 6: este repositorio vive en
`C:\Users\<usuario>\Desktop\...`, así que la entrada `Desktop` de la lista
negra se ignora (contiene la raíz del proyecto). La excepción se evalúa
SIEMPRE contra `PROJECT_ROOT`, nunca contra el `root` que pase el llamante,
de modo que ninguna llamada puede esquivarla eligiendo un root dentro de
`C:\Windows` o de `.ssh`.

Nota de plataforma: `Path.resolve()` es no estricto por defecto desde 3.6, así
que resolver una ruta inexistente NO lanza `FileNotFoundError` (comprobado en
Python 3.11.9). Eso es justo lo que necesita el paso 7 para poder distinguir
"ya existe" de "se puede crear".

Este módulo es intencionadamente autónomo: no importa de `core.config` ni de
`core.constants` para no crear acoplamiento con módulos que están siendo
editados en paralelo.
"""

from __future__ import annotations

import os
import platform
import re
from pathlib import Path

# =============================================================================
# RUTAS BASE
# =============================================================================

# Raíz del proyecto (contiene este archivo en <raíz>/core/paths.py).
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent

# Única zona donde `download_file` puede escribir.
DEFAULT_DOWNLOAD_ROOT: Path = PROJECT_ROOT / "logs" / "evidence"

# Única zona donde `upload_file` puede leer.
DEFAULT_UPLOAD_ROOT: Path = PROJECT_ROOT

# Definido localmente a propósito (no se importa de core.config).
IS_WINDOWS: bool = platform.system() == "Windows"


# =============================================================================
# PATRONES
# =============================================================================

# Cualquier separador, Windows o POSIX, para trocear el texto crudo.
_SEP_RE = re.compile(r"[\\/]+")

# `\\servidor\recurso` o `//servidor/recurso`.
_UNC_RE = re.compile(r"^(\\\\|//)")

# `C:foo` o `C:..\x` -> relativo al directorio actual de la unidad C:.
# `C:\foo` y `C:/foo` NO coinciden (el `(?![\\/])` es lo que lo distingue).
_DRIVE_RELATIVE_RE = re.compile(r"^[A-Za-z]:(?![\\/])")

# Letra de unidad al inicio: `C:`, `d:`, ...
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")

# Nombres de dispositivo reservados por Windows. Comparación sin distinguir
# mayúsculas y sin extensión (`CON.txt` sigue siendo `CON`).
_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)

# Componentes de nombre que delatan autoinicio/atajos. Se comparan sobre los
# componentes en minúsculas, en cualquier posición de la ruta.
_FORBIDDEN_COMPONENTS: frozenset[str] = frozenset({
    "start menu",
    "startup",
})

# Denylist de lectura para archivos de credenciales/secretos del host.
_SENSITIVE_NAMES: frozenset[str] = frozenset({
    "ntuser.dat",
    "id_rsa",
    "id_rsa.pub",
    "id_ed25519",
    "authorized_keys",
    "known_hosts",
    "credentials",
    ".git-credentials",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "shadow",
    ".env",
})

# Directorios de perfiles de navegador: se rechazan SOLO si el mismo camino
# contiene un componente de proveedor (evita falsos positivos con un `default`
# o un `profile.json` cualquiera del proyecto).
_BROWSER_VENDORS: frozenset[str] = frozenset({
    "chrome",
    "chromium",
    "google",
    "firefox",
    "mozilla",
    "microsoft",
    "edge",
    "opera",
    "bravesoftware",
    "vivaldi",
})

_BROWSER_PROFILE_COMPONENTS: frozenset[str] = frozenset(
    {"user data", "default", "profiles", "logins.json", "cookies.sqlite"}
    | {f"profile {i}" for i in range(1, 10)}
)


# =============================================================================
# HELPERS PRIVADOS
# =============================================================================

def _components(text: str) -> list[str]:
    """Trocea el texto crudo de una ruta en componentes, sin el prefijo de unidad."""
    stripped = _DRIVE_PREFIX_RE.sub("", text)
    return [part for part in _SEP_RE.split(stripped) if part not in ("", ".")]


def _safe_resolve(path: Path | str) -> Path:
    """Resuelve una ruta (expanduser + resolve) y convierte fallos en ValueError."""
    try:
        return Path(path).expanduser().resolve()
    except (OSError, RuntimeError, ValueError) as exc:  # p.ej. HOME no definido
        raise ValueError(f"No se pudo resolver la ruta {path!r}: {exc}") from exc


def _env_dir(*names: str, fallback: str | None = None) -> Path | None:
    r"""Devuelve el primer path de variable de entorno que exista.

    Si ninguna está definida y hay `fallback`, lo usa SOLO en Windows (en otro
    sistema `C:\Windows` no significa nada y la comprobación sería ruido).
    """
    for name in names:
        value = os.environ.get(name)
        if value:
            return Path(value)
    if fallback and IS_WINDOWS:
        return Path(fallback)
    return None


def _home() -> Path | None:
    """Directorio home del usuario que ejecuta el MCP, o None si no se puede.

    Se resuelve en cada llamada (y no al importar) para no congelar el valor en
    un entorno donde las variables todavía no están definidas.
    """
    try:
        return Path.home()
    except (RuntimeError, OSError):
        pass
    try:
        expanded = os.path.expanduser("~")
    except Exception:  # pragma: no cover - expanduser no suele lanzar
        return None
    return Path(expanded) if expanded and expanded != "~" else None


def _host_denylist() -> list[Path]:
    r"""Rutas del host que nunca son un objetivo válido (ni lectura ni escritura).

    Las que dependen del entorno se resuelven en cada llamada: en un entorno de
    pruebas `WINDIR` puede no estar definida, y el literal `C:\Windows` solo se
    usa como respaldo cuando estamos en Windows.
    """
    denied: list[Path] = []

    windir = _env_dir("WINDIR", "SystemRoot", fallback=r"C:\Windows")
    if windir is not None:
        denied += [windir, windir / "System32", windir / "SysWOW64", windir / "Boot"]

    for env_names, fallback in (
        (("ProgramFiles",), r"C:\Program Files"),
        (("ProgramFiles(x86)",), r"C:\Program Files (x86)"),
        (("ALLUSERSPROFILE", "ProgramData"), r"C:\ProgramData"),
    ):
        directory = _env_dir(*env_names, fallback=fallback)
        if directory is not None:
            denied.append(directory)

    home = _home()
    if home is not None:
        denied += [
            home / ".ssh",
            home / ".gnupg",
            home / ".aws",
            home / ".config",
            home / "AppData",
            home / "Desktop",
            home / "Documents",
            home / "Downloads",
            home / "NTUSER.DAT",
        ]

    for env_name in ("LOCALAPPDATA", "APPDATA"):
        value = os.environ.get(env_name)
        if value:
            denied.append(Path(value))

    return denied


def _denied_reason(resolved: Path, denylist: list[Path]) -> str | None:
    r"""Devuelve el motivo del rechazo si `resolved` cae en la lista negra.

    Única excepción: una entrada se ignora si contiene la RAÍZ DEL PROYECTO
    (por ejemplo, este repositorio vive en `C:\Users\...\Desktop\...` y la
    entrada `Desktop` lo pisaría, dejando las herramientas inservibles). La
    excepción se evalúa SIEMPRE contra PROJECT_ROOT, nunca contra el `root`
    que pasa el llamante: así ninguna llamada puede desactivar la lista negra
    eligiendo un root dentro de una zona protegida. Y no amplía permisos: el
    paso 5 sigue exigiendo que la ruta esté dentro de `root`.
    """
    for entry in denylist:
        try:
            denied = entry.expanduser().resolve()
        except (OSError, RuntimeError, ValueError):
            continue
        if not (resolved == denied or resolved.is_relative_to(denied)):
            continue
        if denied == PROJECT_ROOT or PROJECT_ROOT.is_relative_to(denied):
            continue  # la zona protegida contiene el proyecto: la entrada no aplica
        return f"ruta protegida del host: {denied}"
    return None


def _forbidden_component(resolved: Path) -> str | None:
    """Motivo del rechazo si algún componente de la ruta es prohibido."""
    parts = [part.lower() for part in resolved.parts]
    for part in parts:
        if part in _FORBIDDEN_COMPONENTS:
            return f"directorio de autoinicio del host: {part!r}"
    if any(part in _BROWSER_VENDORS for part in parts) and any(
        part in _BROWSER_PROFILE_COMPONENTS for part in parts
    ):
        return "perfil de navegador (almacena cookies y contraseñas)"
    return None


def _sensitive_name(resolved: Path) -> str | None:
    """Motivo del rechazo si el nombre del archivo es un secreto conocido."""
    if resolved.name.lower() in _SENSITIVE_NAMES:
        return f"archivo sensible del host: {resolved.name}"
    return None


def describe_root(root: Path) -> str:
    """Devuelve la raíz permitida como texto, para los mensajes de error."""
    try:
        return str(Path(root).expanduser().resolve())
    except (OSError, RuntimeError, ValueError):
        return str(root)


# =============================================================================
# API PÚBLICA
# =============================================================================

def confine_local_path(raw: str, *, root: Path, for_write: bool) -> Path:
    """Resuelve `raw` y exige que quede dentro de `root`. Devuelve el Path resuelto.

    Args:
        raw: Ruta tal cual la pidió el agente (puede ser relativa, con `..`,
            con `~`, con unidad, UNC o con `:`).
        root: Raí permitida. Solo se comparan rutas dentro de ella.
        for_write: True si la ruta se va a ESCRIBIR (aplica 7 y 8).

    Returns:
        La ruta absoluta ya resuelta, sin `..` ni enlaces simbólicos.

    Raises:
        ValueError: En cualquier rechazo, con un mensaje explicativo en español.
    """
    # --- 1. Vacío -------------------------------------------------------------
    if raw is None or not str(raw).strip():
        raise ValueError("La ruta no puede estar vacía.")
    text = str(raw).strip()

    # --- 2. UNC ---------------------------------------------------------------
    # Va antes de resolver: `\\servidor\recurso` es una redirección de red y
    # `resolve()` no la detiene, la convierte en un path de red "válido".
    if _UNC_RE.match(text):
        raise ValueError(
            f"Ruta UNC rechazada: {text!r}. Las rutas de red (\\\\servidor\\recurso) "
            "no están permitidas: la operación debe quedarse en el disco local."
        )

    # --- 3. Unidad relativa y ADS --------------------------------------------
    # Antes de cualquier división por `pathlib` porque en Windows `Path()`
    # acepta `:` dentro de un nombre (`x.txt:hidden` es un flujo de datos
    # alternativo y escribe SIN pisar el archivo original).
    if _DRIVE_RELATIVE_RE.match(text):
        raise ValueError(
            f"Ruta relativa a unidad rechazada: {text!r}. Escribe la ruta absoluta "
            "completa (por ejemplo C:\\...) o una ruta relativa normal."
        )
    for component in _components(text):
        if ":" in component:
            raise ValueError(
                f"Ruta con ':' en un componente rechazada: {text!r} "
                f"(componente {component!r}). Los flujos de datos alternativos "
                "de Windows (ADS) no están permitidos."
            )

    # --- 4. Nombres de dispositivo reservados --------------------------------
    # `CON`, `NUL`, `COM1`... no son archivos normales: apuntan a dispositivos y
    # su uso en `scp` o en una escritura puede colgar el proceso o dejar la ruta
    # en un estado inesperado.
    for component in _components(text):
        if component.split(".")[0].strip().upper() in _RESERVED_DEVICE_NAMES:
            raise ValueError(
                f"Nombre de dispositivo reservado rechazado: {component!r} en {text!r}. "
                "Usa otro nombre de archivo."
            )

    # --- 5. RESOLVER Y CONFINAR (la barrera principal) -----------------------
    # `resolve()` colapsa `..` y los enlaces simbólicos ANTES de comparar, que
    # es lo que hace inofensivo `logs/evidence/../../opencode.json`.
    resolved = _safe_resolve(text)
    root_resolved = _safe_resolve(root)
    if not resolved.is_relative_to(root_resolved):
        raise ValueError(
            f"Ruta fuera de la raíz permitida: {text!r} resuelve a {resolved} y la "
            f"raíz permitida es {describe_root(root_resolved)}. Solo se aceptan rutas "
            "dentro de esa raíz."
        )

    # --- 6. Lista negra del host ---------------------------------------------
    reason = _denied_reason(resolved, _host_denylist())
    if reason:
        raise ValueError(
            f"Ruta fuera de política: {resolved} está en una zona protegida del "
            f"host ({reason})."
        )
    reason = _forbidden_component(resolved)
    if reason:
        raise ValueError(f"Ruta fuera de política: {resolved} ({reason}).")

    # Denylist de lectura: nombres de credenciales/secretos conocidos. Solo
    # lectura, porque copiar una clave a una VM es el caso que hay que cerrar;
    # crear un archivo llamado así dentro de logs/evidence/ es inofensivo.
    if not for_write:
        reason = _sensitive_name(resolved)
        if reason:
            raise ValueError(
                f"Lectura rechazada: {resolved} ({reason}). No se pueden subir "
                "archivos de credenciales o claves del host a una VM."
            )

    # --- 7. Solo escritura: no sobrescribir en silencio ----------------------
    # Es lo que impide que un agente pise un `authorized_keys` o un
    # `machines.json` que ya existe. `exists()` sobre una ruta que todavía no
    # existe es False y no lanza: `resolve()` arriba ya es no estricto.
    if for_write and resolved.exists():
        raise ValueError(
            f"El archivo ya existe: {resolved}. download_file nunca sobrescribe; "
            "borra el archivo anterior o elige otro nombre."
        )

    # --- 8. Solo escritura: crear el padre, al final -------------------------
    # El orden es deliberado: el directorio se crea DESPUÉS de 1-7, así que una
    # ruta rechazada no deja directorios nuevos en el host.
    if for_write:
        try:
            resolved.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ValueError(
                f"No se pudo crear el directorio destino {resolved.parent}: {exc}"
            ) from exc

    return resolved
