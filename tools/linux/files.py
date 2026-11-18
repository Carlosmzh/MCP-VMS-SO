"""
tools/linux/files.py - Operaciones de archivos en Linux.

Usa cat, ls, base64 + sudo -n tee (mismo patrón que tools/files.py) y SCP sin
cambios. Default /home en listados.

write_file_linux preserva el archivo existente como `<path>.bak`
(`sudo -n cp -a`) antes de sobrescribir, y reporta `backup_created` /
`backup_path` en la salida.
"""

import base64
import json
import logging
import shlex
from datetime import datetime
from pathlib import Path

from core.config import get_machine, SCP_TIMEOUT
from core.ssh import (
    build_ssh_args,
    build_scp_args,
    scp_destination,
    run_process,
    clean_output,
)
from core.validation import validate_not_empty, require_confirmation
from core.paths import (
    DEFAULT_DOWNLOAD_ROOT,
    DEFAULT_UPLOAD_ROOT,
    confine_local_path,
)

mcp = None

logger = logging.getLogger(__name__)


from core.audit import audit_log


def register(mcp_instance):
    """Registra las herramientas Linux de archivos con el servidor MCP."""
    global mcp
    mcp = mcp_instance

    @mcp.tool()
    def read_file_linux(machine: str, remote_path: str, max_chars: int = 20000) -> str:
        """Lee un archivo de texto de la VM Linux (cat, sudo -n cat para /etc/*)."""
        validate_not_empty(machine, "machine")
        validate_not_empty(remote_path, "remote_path")
        data = get_machine(machine)

        q_path = shlex.quote(remote_path)
        if remote_path.startswith("/etc/"):
            command = f"sudo -n cat -- {q_path} 2>/dev/null || cat -- {q_path}"
        else:
            command = f"cat -- {q_path}"

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("read_file_linux", machine, f"path={remote_path}")
        return json.dumps(
            clean_output(result, max_chars),
            ensure_ascii=False,
            indent=2,
        )

    @mcp.tool()
    def write_file_linux(machine: str, remote_path: str, content: str, confirm: bool = False) -> str:
        """
        Escribe un archivo de texto en la VM Linux.
        El contenido se codifica en base64 (patrón tools/files.py:92 con sudo -n tee).

        Si el archivo YA existe se lo preserva ANTES de sobrescribir:
        `sudo -n cp -a <path> <path>.bak` (mismo criterio que
        netplan_set_linux / samba_create_share_linux). Sobrescribir es por
        tanto recuperable; para revertir:
        `sudo -n cp -a <path>.bak <path>`.
        Si el destino no existe no hay nada que respaldar y NO se crea un
        `.bak` espurio.

        Salida: `backup_created` (bool) y, cuando se creo, `backup_path`.
        Si la escritura falla DESPUES del backup, `warning` lo dice
        explicitamente (el `.bak` existe y hay que restaurarlo a mano).
        """
        require_confirmation(confirm, "write_file_linux")
        validate_not_empty(machine, "machine")
        validate_not_empty(remote_path, "remote_path")
        data = get_machine(machine)

        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        backup_path = f"{remote_path}.bak"

        # Transporte base64 + bash -s (patrón tools/linux/netplan.py y
        # tools/linux/samba.py) para el bloque multilínea con `set -euo
        # pipefail`: si el backup falla el script aborta ANTES de tocar el
        # destino, y si falla la escritura no se emite FILE_WRITTEN_OK.
        inner_lines = [
            "set -euo pipefail",
            f"F={shlex.quote(remote_path)}",
            'BAK="$F.bak"',
            'if [ -f "$F" ]; then sudo -n cp -a "$F" "$BAK" '
            '&& echo "BACKUP_OK: $BAK"; '
            "else echo 'NEW_FILE (sin backup previo)'; fi",
            f"echo {shlex.quote(encoded)} | base64 -d | "
            'sudo -n tee -- "$F" > /dev/null',
            "echo 'FILE_WRITTEN_OK'",
        ]
        inner = "\n".join(inner_lines) + "\n"
        outer = base64.b64encode(inner.encode("utf-8")).decode("ascii")
        command = f"echo '{outer}' | base64 -d | bash -s"

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("write_file_linux", machine, f"path={remote_path}")

        out = clean_output(result)
        backup_created = "BACKUP_OK" in str(out.get("stdout", ""))
        out["backup_created"] = backup_created
        if backup_created:
            out["backup_path"] = backup_path
            if not out.get("ok"):
                # No tragarse el fallo: el .bak existe y el destino puede
                # haber quedado a medias.
                out["warning"] = (
                    "WRITE_FAILED_WITH_BACKUP: la escritura FALLO, pero el "
                    f"archivo original quedo preservado en {backup_path}. "
                    "El .bak EXISTE: restauralo manualmente si el destino "
                    "quedo a medias."
                )
        return json.dumps(out, ensure_ascii=False, indent=2)

    @mcp.tool()
    def upload_file_linux(
        machine: str, local_path: str, remote_path: str, confirm: bool = False
    ) -> str:
        """
        Sube un archivo desde el host hacia la VM Linux mediante SCP.

        REQUIERE confirm=true. Sin confirm la herramienta no hace nada.

        `local_path` está confinada: solo se lee dentro de la RAÍZ DEL PROYECTO
        (la carpeta que contiene este servidor MCP, ver DEFAULT_UPLOAD_ROOT en
        core/paths.py). Cualquier ruta fuera de ella se rechaza, incluidos los
        intentos de traversal (`..`), las rutas UNC, las rutas absolutas del
        host (.ssh, .gnupg, .aws, NTUSER.DAT, AppData, perfiles de navegador) y
        los archivos de credenciales (id_rsa, .env, credentials...).
        Usa una ruta relativa al proyecto, por ejemplo `config/machines.example.json`.
        """
        require_confirmation(confirm, "upload_file_linux")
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

        audit_log("upload_file_linux", machine, f"local={local_path} remote={remote_path}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def download_file_linux(
        machine: str, remote_path: str, local_path: str, confirm: bool = False
    ) -> str:
        """
        Descarga un archivo desde la VM Linux hacia el host mediante SCP.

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
        require_confirmation(confirm, "download_file_linux")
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

        audit_log("download_file_linux", machine, f"remote={remote_path} local={local_path}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def list_directory_linux(machine: str, remote_path: str = "/home") -> str:
        """Lista el contenido de un directorio remoto Linux (ls -la).

        Default: /home. Pasá la ruta explícita para no listar un directorio
        distinto del que esperás.
        """
        validate_not_empty(machine, "machine")
        data = get_machine(machine)

        q_path = shlex.quote(remote_path)
        command = f"ls -la -- {q_path}"

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("list_directory_linux", machine, f"path={remote_path}")
        return json.dumps(clean_output(result, 30000), ensure_ascii=False, indent=2)
