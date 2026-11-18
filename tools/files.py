"""
tools/files.py - Operaciones de archivos.

Proporciona herramientas para leer, escribir, subir, descargar
y listar archivos/directorios en VMs remotas.
"""

import base64
import json
import logging
import shlex
from datetime import datetime

from core.config import get_machine, IS_WINDOWS
from core.ps_escape import escape_ps_single_quote
from core.ssh import (
    build_ssh_args,
    build_scp_args,
    scp_destination,
    run_process,
    clean_output,
    SCP_TIMEOUT,
)
from core.paths import (
    DEFAULT_DOWNLOAD_ROOT,
    DEFAULT_UPLOAD_ROOT,
    confine_local_path,
)
from core.validation import validate_not_empty, require_confirmation

mcp = None

logger = logging.getLogger(__name__)


from core.audit import audit_log


def register(mcp_instance):
    """Registra las herramientas de archivos con el servidor MCP."""
    global mcp
    mcp = mcp_instance

    @mcp.tool()
    def read_file(machine: str, remote_path: str, max_chars: int = 20000) -> str:
        """Lee un archivo de texto de la VM."""
        validate_not_empty(machine, "machine")
        validate_not_empty(remote_path, "remote_path")
        data = get_machine(machine)
        os_type = data.get("os", "unknown")

        if os_type == "windows":
            esc_remote_path = escape_ps_single_quote(remote_path)
            command = f"Get-Content -Raw -LiteralPath '{esc_remote_path}'"
        elif os_type == "linux":
            command = f"cat -- {shlex.quote(remote_path)}"
        else:
            raise ValueError(f"OS no soportado: {os_type}")

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("read_file", machine, f"path={remote_path}")
        return json.dumps(
            clean_output(result, max_chars),
            ensure_ascii=False,
            indent=2,
        )

    # Marcador de backup emitido por el flujo remoto de write_file. Es un
    # literal fijo (no derivado del path/contenido) para poder parsearlo
    # sin ambigüedad desde stdout.
    _WRITE_BACKUP_MARKER = "BACKUP_OK"

    _WRITE_BACKUP_WARNING = (
        "WRITE_FAILED_WITH_BACKUP: la escritura FALLO, pero el archivo "
        "original quedo preservado en {backup_path}. El .bak EXISTE: "
        "restauralo manualmente si el destino quedo a medias."
    )

    @mcp.tool()
    def write_file(machine: str, remote_path: str, content: str, confirm: bool = False) -> str:
        """
        Escribe un archivo de texto en la VM.
        El contenido se codifica en base64 para evitar problemas de comillas.

        Si el archivo YA existe en la VM se lo preserva ANTES de sobrescribir:
        se copia a `<remote_path>.bak` (equivalente a `cp -a`). Sobrescribir es
        por tanto recuperable; para revertir:
        `Copy-Item -LiteralPath '<path>.bak' -Destination '<path>'`.
        Si el destino no existe no hay nada que respaldar y NO se crea un
        `.bak` espurio.

        Salida: `backup_created` (bool) y, cuando se creo, `backup_path`.
        Si la escritura falla DESPUES del backup, `warning` lo dice
        explicitamente (el `.bak` existe y hay que restaurarlo a mano).
        """
        require_confirmation(confirm, "write_file")
        validate_not_empty(machine, "machine")
        validate_not_empty(remote_path, "remote_path")
        data = get_machine(machine)
        os_type = data.get("os", "unknown")

        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        backup_path = f"{remote_path}.bak"

        if os_type == "windows":
            esc_remote_path = escape_ps_single_quote(remote_path)
            esc_backup_path = escape_ps_single_quote(backup_path)
            command = (
                f"$b64='{encoded}'; "
                f"$bytes=[Convert]::FromBase64String($b64); "
                f"$text=[Text.Encoding]::UTF8.GetString($bytes); "
                f"if (Test-Path -LiteralPath '{esc_remote_path}' -PathType Leaf) {{ "
                f"Copy-Item -LiteralPath '{esc_remote_path}' "
                f"-Destination '{esc_backup_path}' -Force -ErrorAction Stop; "
                f"Write-Output '{_WRITE_BACKUP_MARKER}: {esc_backup_path}' "
                f"}} else {{ Write-Output 'NEW_FILE (sin backup previo)' }}; "
                f"Set-Content -LiteralPath '{esc_remote_path}' "
                f"-Value $text -Encoding UTF8; "
                f"Write-Output 'FILE_WRITTEN_OK'"
            )
        elif os_type == "linux":
            q_path = shlex.quote(remote_path)
            q_bak = shlex.quote(backup_path)
            command = (
                f"if [ -f {q_path} ]; then "
                f"sudo cp -a -- {q_path} {q_bak} "
                f"&& echo '{_WRITE_BACKUP_MARKER}'; "
                f"else echo 'NEW_FILE (sin backup previo)'; fi; "
                f"echo '{encoded}' | base64 -d | "
                f"sudo tee -- {q_path} > /dev/null"
            )
        else:
            raise ValueError(f"OS no soportado: {os_type}")

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("write_file", machine, f"path={remote_path}")

        out = clean_output(result)
        backup_created = _WRITE_BACKUP_MARKER in str(out.get("stdout", ""))
        out["backup_created"] = backup_created
        if backup_created:
            out["backup_path"] = backup_path
            if not out.get("ok"):
                # No tragarse el fallo: el .bak existe y el destino puede
                # haber quedado a medias.
                out["warning"] = _WRITE_BACKUP_WARNING.format(
                    backup_path=backup_path
                )
        return json.dumps(out, ensure_ascii=False, indent=2)

    @mcp.tool()
    def upload_file(
        machine: str,
        local_path: str,
        remote_path: str,
        confirm: bool = False,
    ) -> str:
        """
        Sube un archivo desde el host hacia la VM mediante SCP.

        REQUIERE confirm=true. Sin confirm la herramienta no hace nada.

        `local_path` está confinada: solo se lee dentro de la RAÍZ DEL PROYECTO
        (la carpeta que contiene este servidor MCP, ver DEFAULT_UPLOAD_ROOT en
        core/paths.py). Cualquier ruta fuera de ella se rechaza, incluidos los
        intentos de traversal (`..`), las rutas UNC, las rutas absolutas del
        host (.ssh, .gnupg, .aws, NTUSER.DAT, AppData, perfiles de navegador) y
        los archivos de credenciales (id_rsa, .env, credentials...).
        Usa una ruta relativa al proyecto, por ejemplo `config/machines.example.json`.
        """
        require_confirmation(confirm, "upload_file")
        validate_not_empty(machine, "machine")
        validate_not_empty(local_path, "local_path")
        validate_not_empty(remote_path, "remote_path")
        data = get_machine(machine)

        local = confine_local_path(
            local_path, root=DEFAULT_UPLOAD_ROOT, for_write=False
        )
        if not local.is_file():
            raise ValueError(f"No es un archivo: {local}")

        host = data["ssh_host"]
        destination = scp_destination(host, remote_path)

        args = build_scp_args(host, str(local), remote_path, direction="upload")

        result = run_process(args, timeout=SCP_TIMEOUT)

        audit_log("upload_file", machine, f"local={local_path} remote={remote_path}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def download_file(
        machine: str,
        remote_path: str,
        local_path: str,
        confirm: bool = False,
    ) -> str:
        """
        Descarga un archivo desde la VM hacia el host mediante SCP.

        REQUIERE confirm=true. Sin confirm la herramienta no hace nada.

        `local_path` está confinada de forma ESTRICTA: solo puede estar dentro
        de `<raíz del proyecto>/logs/evidence/` (ver DEFAULT_DOWNLOAD_ROOT en
        core/paths.py). Cualquier otra ruta se rechaza, incluidos los intentos
        de traversal (`..`), las rutas UNC y las rutas absolutas del host
        (Desktop, Documents, Downloads, .ssh, AppData, Windows, Program Files).

        Además NUNCA sobrescribe: si el archivo ya existe, borra el anterior o
        elige otro nombre.

        Usa una ruta relativa al proyecto, por ejemplo `logs/evidence/mi-informe.txt`.
        """
        require_confirmation(confirm, "download_file")
        validate_not_empty(machine, "machine")
        validate_not_empty(remote_path, "remote_path")
        validate_not_empty(local_path, "local_path")
        data = get_machine(machine)

        # El mkdir va DESPUÉS del confinamiento: una ruta rechazada no puede
        # dejar directorios nuevos en el host.
        target = confine_local_path(
            local_path, root=DEFAULT_DOWNLOAD_ROOT, for_write=True
        )
        target.parent.mkdir(parents=True, exist_ok=True)

        host = data["ssh_host"]
        source = scp_destination(host, remote_path)

        args = build_scp_args(host, remote_path, str(target), direction="download")

        result = run_process(args, timeout=SCP_TIMEOUT)

        audit_log("download_file", machine, f"remote={remote_path} local={local_path}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def list_directory(machine: str, remote_path: str = "C:\\") -> str:
        """Lista el contenido de un directorio remoto."""
        validate_not_empty(machine, "machine")
        data = get_machine(machine)
        os_type = data.get("os", "unknown")

        if os_type == "windows":
            esc_remote_path = escape_ps_single_quote(remote_path)
            command = (
                f"Get-ChildItem -LiteralPath '{esc_remote_path}' | "
                f"Select-Object Name,Length,LastWriteTime,Mode | "
                f"ConvertTo-Json -Compress"
            )
        elif os_type == "linux":
            command = f"ls -la {shlex.quote(remote_path)}"
        else:
            raise ValueError(f"OS no soportado: {os_type}")

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        if os_type == "windows" and result["ok"] and result["stdout"].strip():
            try:
                parsed = json.loads(result["stdout"])
                if isinstance(parsed, dict):
                    result["stdout"] = json.dumps([parsed], ensure_ascii=False, indent=2)
            except json.JSONDecodeError:
                pass

        audit_log("list_directory", machine, f"path={remote_path}")
        return json.dumps(clean_output(result, 30000), ensure_ascii=False, indent=2)
