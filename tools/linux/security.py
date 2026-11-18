"""
tools/linux/security.py - Seguridad Linux.

Política de contraseñas vía chage/login.defs, carpetas compartidas
vía configuración Samba y firewall vía ufw.
"""

import base64
import json
import logging
from datetime import datetime

from core.config import get_machine
from core.ssh import build_ssh_args, run_process, clean_output
from core.validation import validate_not_empty, require_confirmation

mcp = None

logger = logging.getLogger(__name__)


def _sq(text: str) -> str:
    """Comilla simple segura para shell remoto."""
    return "'" + str(text).replace("'", "'\"'\"'") + "'"


from core.audit import audit_log


def register(mcp_instance):
    """Registra las herramientas Linux de seguridad con el servidor MCP."""
    global mcp
    mcp = mcp_instance

    @mcp.tool()
    def get_password_policy_linux(machine: str) -> str:
        """Obtiene la política de contraseñas Linux (login.defs + chage)."""
        validate_not_empty(machine, "machine")
        data = get_machine(machine)

        command = (
            "echo '--- LOGIN.DEFS ---'; grep -E '^(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_MIN_LEN|PASS_WARN_AGE)' /etc/login.defs; "
            "echo '--- CHAGE (root) ---'; sudo -n /usr/bin/chage -l root 2>/dev/null || chage -l $(whoami)"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("get_password_policy_linux", machine, "ok" if result["ok"] else "failed")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def set_password_policy_linux(
        machine: str,
        min_pw_length: int = 0,
        max_pw_age: int = 0,
        min_pw_age: int = 0,
        unique_pw_count: int = 0,
        confirm: bool = False,
    ) -> str:
        """
        Cambia la política de contraseñas Linux (chage/login.defs, requiere confirm).
        Usa 0 para no cambiar un parámetro.
        """
        require_confirmation(confirm, "set_password_policy_linux")
        validate_not_empty(machine, "machine")
        data = get_machine(machine)

        parts = []
        if max_pw_age > 0:
            parts.append(f"sudo -n /usr/bin/chage -M {int(max_pw_age)} $(whoami)")
        if min_pw_age > 0:
            parts.append(f"sudo -n /usr/bin/chage -m {int(min_pw_age)} $(whoami)")
        if min_pw_length > 0:
            parts.append(
                f"sudo -n /bin/sed -i 's/^PASS_MIN_LEN.*/PASS_MIN_LEN {int(min_pw_length)}/' /etc/login.defs"
            )
        if unique_pw_count > 0:
            parts.append(
                f"grep -q 'remember=' /etc/pam.d/common-password 2>/dev/null && "
                f"sudo -n /bin/sed -i 's/remember=[0-9]*/remember={int(unique_pw_count)}/' /etc/pam.d/common-password || "
                f"echo 'UNIQUE_PW_REQUIRES_MANUAL_PAM_EDIT'"
            )
        if not parts:
            parts.append("echo 'NO_CHANGES_REQUESTED'")
        else:
            parts.append("echo 'PASSWORD_POLICY_UPDATED_OK'")
        command = "; ".join(parts)

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("set_password_policy_linux", machine, f"max={max_pw_age} min_len={min_pw_length}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def list_shared_folders_linux(machine: str) -> str:
        """Lista carpetas compartidas Samba en Linux (smb.conf + smbstatus)."""
        validate_not_empty(machine, "machine")
        data = get_machine(machine)

        command = (
            "echo '--- SMB.CONF SHARES ---'; grep -E '^\\[.*\\]' /etc/samba/smb.conf 2>/dev/null || echo 'NO_SAMBA_CONFIG'; "
            "echo '--- SMBSTATUS ---'; smbstatus --shares 2>/dev/null || echo 'SMBSTATUS_UNAVAILABLE'"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("list_shared_folders_linux", machine, "ok" if result["ok"] else "failed")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def get_firewall_status_linux(machine: str) -> str:
        """Obtiene el estado del firewall Linux (ufw status)."""
        validate_not_empty(machine, "machine")
        data = get_machine(machine)

        command = "sudo -n ufw status verbose 2>/dev/null || sudo -n iptables -L -n"

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("get_firewall_status_linux", machine, "ok" if result["ok"] else "failed")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def create_shared_folder_linux(
        machine: str, name: str, path: str, description: str = "", confirm: bool = False
    ) -> str:
        """Crea una carpeta compartida Samba en Linux (requiere confirm).

        Mismas guardas que su gemelo L2 samba_create_share_linux: backup .bak,
        mkdir -p, append del bloque, testparm (si falla restaura .bak y
        aborta), restart smbd y verificacion. Si el share ya existe devuelve
        ok con already_exists=true sin modificar nada.
        """
        require_confirmation(confirm, "create_shared_folder_linux")
        validate_not_empty(machine, "machine")
        validate_not_empty(name, "name")
        validate_not_empty(path, "path")
        data = get_machine(machine)

        block = [
            f"[{name}]",
            f"   path = {path}",
            f"   comment = {description or name}",
            "   browseable = yes",
            "   read only = no",
        ]
        printf_lines = "; ".join(f"printf '%s\\n' {_sq(line)}" for line in block)

        inner_lines = [
            "set -euo pipefail",
            "CONF='/etc/samba/smb.conf'",
            "BAK='/etc/samba/smb.conf.bak'",
            f"SHARE={_sq(name)}",
            f"SHARE_PATH={_sq(path)}",
            'if [ ! -f "$CONF" ]; then echo "NO_SAMBA_CONFIG: $CONF" >&2; exit 1; fi',
            'if grep -qF "[$SHARE]" "$CONF" 2>/dev/null; then '
            'echo "SHARE_ALREADY_EXISTS: $SHARE"; exit 0; fi',
            'sudo -n cp -a "$CONF" "$BAK" && echo "BACKUP_OK: $BAK"',
            'sudo -n mkdir -p "$SHARE_PATH"',
            'TMP="$(mktemp /tmp/mcp-samba.XXXXXX)"',
            f"( {printf_lines}; ) > \"$TMP\"",
            'sudo -n tee -a "$CONF" < "$TMP" > /dev/null',
            'rm -f "$TMP"',
            "if ! sudo -n testparm -s > /dev/null 2>&1; then "
            "echo 'TESTPARM_FAILED: restaurando .bak' >&2; "
            'sudo -n cp -a "$BAK" "$CONF"; exit 1; fi',
            "sudo -n systemctl restart smbd 2>/dev/null || sudo -n service smbd restart",
            'sudo -n testparm -s 2>/dev/null | grep -A5 -F "[$SHARE]" || true',
            "echo 'SHARE_CREATED_OK'",
        ]
        inner = "\n".join(inner_lines) + "\n"
        outer = base64.b64encode(inner.encode("utf-8")).decode("ascii")
        command = f"echo '{outer}' | base64 -d | bash -s"

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=120,
        )
        out = clean_output(result)
        if "SHARE_ALREADY_EXISTS" in str(out.get("stdout", "")):
            out["already_exists"] = True

        audit_log("create_shared_folder_linux", machine, f"name={name} path={path}")
        return json.dumps(out, ensure_ascii=False, indent=2)
