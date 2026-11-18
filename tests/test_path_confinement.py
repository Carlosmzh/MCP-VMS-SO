"""
tests/test_path_confinement.py - Confinamiento de rutas del host (core/paths.py).

`core.paths.confine_local_path` APLICABA una lista de comprobaciones en ORDEN
FIJO (ver su docstring: 1 vacío, 2 UNC, 3 unidad-relativa/ADS, 4 dispositivo
reservado, 5 resolver+confinar a la raíz, 6 lista negra del host, 7 no
sobrescribir, 8 mkdir del padre). Este módulo verifica cada paso.

Dos decisiones de diseño que importan, porque antes los tests NO las tenían:

1. Sin helper que se trague la excepción. Antes cada test pasaba por
   `_confine()`, que hacía `except Exception: pytest.xfail(...)`. Como
   `pytest.xfail` lanza, el `pytest.raises(ValueError)` exterior NUNCA veía el
   ValueError que el código ya lanzaba: los 13 tests estaban en xfail "porque
   el código no estaba implementado" cuando en realidad el código SÍ rechazaba.
   Aquí se llama a `confine_local_path` directamente.

2. Cada test fija el `root` para que SU comprobación sea la que dispara. El
   orden del paso 5 (resolver+confinar) va ANTES del paso 6 (lista negra): con
   un root ajeno (los antiguos tests usaban `C:\allowed`, que no existe), el
   paso 5 rechazaba siempre y la denylist nunca llegaba a ejercitarse. El test
   pasaba "por el motivo equivocado". Aquí el root CONTIENE la ruta sensible
   (o es un temporal bajo la raíz permitida), de modo que el rechazo lo
   produce el paso que el test pretende verificar, y se comprueba con `match=`
   sobre el mensaje real.

Los roots son absolutos y vienen de core.paths, así que los tests no dependen
del CWD ni del nombre de usuario de la máquina.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from core import paths
from core.paths import DEFAULT_DOWNLOAD_ROOT, DEFAULT_UPLOAD_ROOT, confine_local_path

WINDIR = Path(os.environ.get("WINDIR") or os.environ.get("SystemRoot") or r"C:\Windows")
PROGRAM_FILES = Path(
    os.environ.get("ProgramFiles") or os.environ.get("ProgramW6432") or r"C:\Program Files"
)
HOME = Path.home()

# La denylist del host de core/paths.py es específica de Windows (WINDIR,
# Program Files, %LOCALAPPDATA%, .ssh del home...). En otro SO esas entradas
# no existen y el rechazo sería otro o no habría rechazo: en esas plataformas
# el paso 6 no tiene nada que verificar y el test no debe fingir lo contrario.
requires_windows_denylist = pytest.mark.skipif(
    not paths.IS_WINDOWS,
    reason="la lista negra del host de core/paths.py solo tiene entradas en Windows",
)


# =============================================================================
# PASOS 1-4: comprobaciones textuales (no dependen del root)
# =============================================================================

def test_reject_empty():
    with pytest.raises(ValueError, match="no puede estar vac"):
        confine_local_path("   ", root=DEFAULT_DOWNLOAD_ROOT, for_write=False)


def test_reject_unc():
    """Paso 2: UNC, antes de resolver (`resolve()` no detiene una redirección)."""
    with pytest.raises(ValueError, match="Ruta UNC rechazada"):
        confine_local_path(r"\\server\share\x", root=DEFAULT_DOWNLOAD_ROOT, for_write=False)


def test_reject_unc_forward_slashes():
    with pytest.raises(ValueError, match="Ruta UNC rechazada"):
        confine_local_path("//server/share/x", root=DEFAULT_DOWNLOAD_ROOT, for_write=False)


def test_reject_drive_relative():
    """Paso 3: `C:foo` es relativo al directorio actual de la unidad."""
    with pytest.raises(ValueError, match="relativa a unidad rechazada"):
        confine_local_path(r"C:foo.txt", root=DEFAULT_DOWNLOAD_ROOT, for_write=False)


def test_reject_ads():
    """Paso 3: flujo de datos alternativo; `pathlib` lo aceptaría como nombre."""
    with pytest.raises(ValueError, match="ADS"):
        confine_local_path(
            r"C:\Temp\x.txt:hidden", root=r"C:\Temp", for_write=False
        )


def test_reject_con():
    """Paso 4: nombre de dispositivo reservado (CON.txt también es CON)."""
    with pytest.raises(ValueError, match="Nombre de dispositivo reservado"):
        confine_local_path(
            str(DEFAULT_DOWNLOAD_ROOT / "CON"), root=DEFAULT_DOWNLOAD_ROOT, for_write=False
        )


def test_reject_con_with_extension():
    with pytest.raises(ValueError, match="Nombre de dispositivo reservado"):
        confine_local_path(
            str(DEFAULT_DOWNLOAD_ROOT / "con.txt"), root=DEFAULT_DOWNLOAD_ROOT, for_write=False
        )


# =============================================================================
# PASO 5: resolver + confinar a la raíz (la barrera principal)
# =============================================================================

def test_reject_outside_root():
    """El rejection más genérico: la ruta resuelta cae fuera del root."""
    with pytest.raises(ValueError, match="fuera de la raíz permitida"):
        confine_local_path(
            str(DEFAULT_DOWNLOAD_ROOT / ".." / ".." / "opencode.json"),
            root=DEFAULT_DOWNLOAD_ROOT,
            for_write=False,
        )


def test_reject_traversal_mixed():
    """
    `logs/evidence/../../opencode.json` colapsa a <proyecto>/opencode.json: el
    `..` se resuelve ANTES de comparar, que es lo que lo vuelve inofensivo.
    """
    sneaky = str(DEFAULT_DOWNLOAD_ROOT / ".." / ".." / "opencode.json")
    assert ".." in sneaky  # el intento de traversal es real, no una ruta plana
    with pytest.raises(ValueError, match="fuera de la raíz permitida"):
        confine_local_path(sneaky, root=DEFAULT_DOWNLOAD_ROOT, for_write=False)


def test_reject_traversal_up():
    """
    Climb de varios niveles hasta una zona sensible (.ssh) y regreso: aunque
    la ruta "parezca" acabar dentro de la raíz por texto, se resuelve y se
    rechaza.
    """
    with pytest.raises(ValueError, match="fuera de la raíz permitida"):
        confine_local_path(
            str(
                DEFAULT_DOWNLOAD_ROOT
                / ".."
                / ".."
                / ".."
                / ".."
                / "Users"
                / "ASUS"
                / ".ssh"
                / "authorized_keys"
            ),
            root=DEFAULT_DOWNLOAD_ROOT,
            for_write=False,
        )


def test_accept_traversal_that_stays_inside_root():
    """
    Contrapositiva del traversal: un `..` que NO sale de la raíz se colapsa y se
    acepta. Si esto fallara, el detector no estaría "colapsando" sino negando
    todo `..`, que es un comportamiento distinto (y bastante menos usable).
    """
    raw = str(DEFAULT_DOWNLOAD_ROOT / "sub" / ".." / "ok.txt")
    assert confine_local_path(raw, root=DEFAULT_DOWNLOAD_ROOT, for_write=False) == (
        DEFAULT_DOWNLOAD_ROOT / "ok.txt"
    )


# =============================================================================
# PASO 6: lista negra del host (el root CONTIENE la ruta, así que el paso 5
# pasa y quien rechaza es la denylist)
# =============================================================================

@requires_windows_denylist
def test_reject_windows_system32():
    """El root ES WINDIR: el paso 5 pasa y el rechazo lo produce la denylist."""
    with pytest.raises(ValueError, match="zona protegida del host"):
        confine_local_path(
            str(WINDIR / "System32" / "evil.dll"), root=WINDIR, for_write=False
        )


@requires_windows_denylist
def test_reject_program_files():
    with pytest.raises(ValueError, match="zona protegida del host"):
        confine_local_path(
            str(PROGRAM_FILES / "x"), root=PROGRAM_FILES, for_write=False
        )


@requires_windows_denylist
def test_reject_read_denylist_ssh():
    """
    `~/.ssh` está en la denylist del host. El root es el home, así que la ruta
    SÍ está dentro de la raíz y lo que la rechaza es la lista negra.
    """
    with pytest.raises(ValueError, match="zona protegida del host"):
        confine_local_path(
            str(HOME / ".ssh" / "id_rsa"), root=HOME, for_write=False
        )


@requires_windows_denylist
def test_reject_read_denylist_aws():
    """`~/.aws` en la denylist; se mantiene el `~` para ejercitar expanduser."""
    with pytest.raises(ValueError, match="zona protegida del host"):
        confine_local_path("~/.aws/credentials", root=HOME, for_write=False)


@requires_windows_denylist
def test_reject_read_denylist_ntuser():
    """`NTUSER.DAT` del home está en la denylist (como ruta exacta)."""
    with pytest.raises(ValueError, match="zona protegida del host"):
        confine_local_path(str(HOME / "NTUSER.DAT"), root=HOME, for_write=False)


@requires_windows_denylist
def test_sensitive_name_is_read_denied_but_write_allowed():
    """
    El otro brazo de la denylist: `_SENSITIVE_NAMES` bloquea por NOMBRE y solo
    en lectura (copiar una clave a una VM es lo que hay que cerrar; crear un
    archivo llamado así dentro de logs/evidence/ es inofensivo).

    Para que el nombre sea y no la raíz lo que rechaza, la ruta va dentro de
    la zona permitida y con `for_write=False` el nombre salta; con
    `for_write=True` la comprobación se omite por diseño y la llamada sale.

    No crea ningún archivo: `for_write=True` solo haría mkdir del padre, que
    ya existe.
    """
    target = DEFAULT_DOWNLOAD_ROOT / "NTUSER.DAT"
    with pytest.raises(ValueError, match="archivo sensible"):
        confine_local_path(str(target), root=DEFAULT_DOWNLOAD_ROOT, for_write=False)
    assert confine_local_path(
        str(target), root=DEFAULT_DOWNLOAD_ROOT, for_write=True
    ) == target
    assert not target.exists(), "el test no debe crear archivos en el host"


# =============================================================================
# PASOS 7-8: solo escritura
# =============================================================================

@pytest.fixture
def existing_download_target():
    """Archivo que YA existe en la zona de descarga, con limpieza garantizada.

    El `finally` con unlink idempotente es lo que permite ejecutar la suite dos
    veces seguidas sin que la segunda vez encuentre el archivo de la primera.
    """
    DEFAULT_DOWNLOAD_ROOT.mkdir(parents=True, exist_ok=True)
    target = DEFAULT_DOWNLOAD_ROOT / "pytest-confine-existing.txt"
    target.write_text("contenido previo\n", encoding="utf-8")
    try:
        yield target
    finally:
        target.unlink(missing_ok=True)


def test_for_write_rejects_existing_file(existing_download_target):
    """
    Paso 7: `download_file` nunca sobrescribe en silencio. El archivo se crea
    aquí (antes el test asumía que existía, así que en una máquina limpia
    fallaba), y el rechazo no lo borra.
    """
    with pytest.raises(ValueError, match="ya existe"):
        confine_local_path(
            str(existing_download_target),
            root=DEFAULT_DOWNLOAD_ROOT,
            for_write=True,
        )
    assert existing_download_target.exists()
    assert existing_download_target.read_text(encoding="utf-8") == "contenido previo\n"


def test_for_write_creates_parent_directory():
    """Paso 8: el padre se crea, y SOLO después de pasar 1-7."""
    target = DEFAULT_DOWNLOAD_ROOT / "pytest-confine-newdir" / "nuevo.txt"
    try:
        resolved = confine_local_path(
            str(target), root=DEFAULT_DOWNLOAD_ROOT, for_write=True
        )
        assert resolved == target
        assert target.parent.is_dir()
        assert not target.exists(), "confinement no debe escribir el archivo"
    finally:
        if target.parent.is_dir():
            target.parent.rmdir()


def test_rejected_write_does_not_create_directories():
    """
    Paso 8 es el ÚLTIMO: el padre se crea después de 1-7, así que una escritura
    rechazada no puede dejar directorios nuevos en el host. Aquí se rechaza en
    el paso 5 y con `for_write=True`, que es donde el mkdir sería el efecto
    secundario peligroso.
    """
    ghost = DEFAULT_DOWNLOAD_ROOT.parent / "pytest-confine-ghost" / "x.txt"
    with pytest.raises(ValueError, match="fuera de la raíz permitida"):
        confine_local_path(str(ghost), root=DEFAULT_DOWNLOAD_ROOT, for_write=True)
    assert not ghost.parent.exists()


# =============================================================================
# ACEPTACIÓN dentro de la raíz
# =============================================================================

def test_accept_inside_root():
    res = confine_local_path(
        str(DEFAULT_DOWNLOAD_ROOT / "ok.txt"), root=DEFAULT_DOWNLOAD_ROOT, for_write=False
    )
    assert res == DEFAULT_DOWNLOAD_ROOT / "ok.txt"
    assert res.is_relative_to(DEFAULT_DOWNLOAD_ROOT)
    assert ".." not in res.parts


def test_accept_inside_root_subdir():
    res = confine_local_path(
        str(DEFAULT_DOWNLOAD_ROOT / "sub" / "dir" / "file.log"),
        root=DEFAULT_DOWNLOAD_ROOT,
        for_write=False,
    )
    assert res == DEFAULT_DOWNLOAD_ROOT / "sub" / "dir" / "file.log"
    assert res.is_relative_to(DEFAULT_DOWNLOAD_ROOT)


def test_accept_uses_upload_root_by_default():
    """
    `upload_file` confina a DEFAULT_UPLOAD_ROOT (el proyecto entero), que es
    un root DISTINTO del de `download_file`: son dos puertas, no una.
    """
    res = confine_local_path(
        str(DEFAULT_UPLOAD_ROOT / "core" / "paths.py"),
        root=DEFAULT_UPLOAD_ROOT,
        for_write=False,
    )
    assert res == DEFAULT_UPLOAD_ROOT / "core" / "paths.py"
