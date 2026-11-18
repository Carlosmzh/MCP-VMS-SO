"""
tools/users.py - Gestión de usuarios y grupos.

Proporciona herramientas para administrar usuarios locales,
grupos y miembros de grupos en VMs Windows.
"""

import base64
import json
import logging
from datetime import datetime

from core.config import get_machine
from core.constants import PRIVILEGED_GROUPS
from core.ps_escape import escape_ps_single_quote
from core.security_gate import ACK_IRREVERSIBLE, require_double_confirm
from core.ssh import build_ssh_args, run_process, clean_output
from core.validation import validate_not_empty, require_confirmation

mcp = None

logger = logging.getLogger(__name__)

# Comparación case-insensitive de los grupos privilegiados (Fase 3).
# Se calcula UNA vez a nivel de módulo (nunca por llamada).
_PRIVILEGED_GROUPS_CI: frozenset = frozenset(
    str(g).strip().lower() for g in PRIVILEGED_GROUPS
)

PLAINTEXT_PASSWORD_WARNING = (
    "AVISO SEGURIDAD: 'create_user' recibió la contraseña en claro (parámetro "
    "'password'). Se ha convertido a base64 para no aparecer en la línea de "
    "comandos de ssh.exe, pero sigue siendo el método obsoleto: cualquier "
    "proceso local puede leer Win32_Process.CommandLine. Usa 'password_b64' "
    "(base64 UTF-8). El valor de la contraseña no se registra en ningún log."
)


def _is_privileged_group(group: str) -> bool:
    """True si el grupo es privilegiado (Administrators, Domain Admins, ...)."""
    return str(group).strip().lower() in _PRIVILEGED_GROUPS_CI


def _group_l2_dry_run(
    machine: str,
    group: str,
    confirm: bool,
    acknowledge: bool,
    ack_text: str,
    echo_group: str,
    tool: str,
):
    """Gate L2 ACK_IRREVERSIBLE con eco del grupo; JSON dry_run o None.

    Solo se aplica a grupos privilegiados: dar de alta a alguien en
    Administrators es escalada de privilegios, igual que retirarlo deja la
    cuenta sin permisos y puede romper servicios. Sin el L2 completo
    retorna dry_run y NO toca SSH (fail-closed, contrato del proyecto).
    """
    target = group.strip()
    # echo_group es lo que el llamador REITE (queda fail-closed si falta o no
    # coincide); target es lo que se espera. Igual patrón que set_ip_address
    # (echo_confirm vs ip_address).
    gate = require_double_confirm(
        confirm, acknowledge, ack_text, ACK_IRREVERSIBLE,
        echo_group, target, tool,
    )
    if gate["ok"]:
        return None
    gate["machine"] = machine
    gate["echo_group"] = target
    audit_log(
        tool,
        machine,
        f"dry_run L2 grupo privilegiado={target} "
        f"missing={','.join(gate.get('missing', []))}",
    )
    return json.dumps(gate, ensure_ascii=False, indent=2)


def _redact_secrets(result: dict, *secrets: str) -> dict:
    """Reemplaza secretos en command/stdout/stderr por *** (no loguear claves)."""
    redacted_cmd = []
    for part in result.get("command", []):
        text = str(part)
        for s in secrets:
            if s:
                text = text.replace(s, "***")
        # Si el fragmento aún parece contener el b64/command sensible, marcarlo.
        redacted_cmd.append(text)
    # Nunca exponer el comando completo con secreto: resumir.
    result["command"] = ["REDACTED"] if any("***" in c for c in redacted_cmd) else redacted_cmd
    for key in ("stdout", "stderr"):
        text = str(result.get(key, ""))
        for s in secrets:
            if s:
                text = text.replace(s, "***")
        result[key] = text
    return result


from core.audit import audit_log


def register(mcp_instance):
    """Registra las herramientas de usuarios con el servidor MCP."""
    global mcp
    mcp = mcp_instance

    @mcp.tool()
    def list_users(machine: str) -> str:
        """Lista los usuarios locales de la VM."""
        validate_not_empty(machine, "machine")
        data = get_machine(machine)

        command = (
            "Get-LocalUser | "
            "Select-Object Name,Enabled,LastLogon,PasswordRequired,Description | "
            "ConvertTo-Json -Compress"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        if result["ok"] and result["stdout"].strip():
            try:
                parsed = json.loads(result["stdout"])
                if isinstance(parsed, dict):
                    result["stdout"] = json.dumps([parsed], ensure_ascii=False, indent=2)
            except json.JSONDecodeError:
                pass

        audit_log("list_users", machine, "ok" if result["ok"] else "failed")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def create_user(
        machine: str,
        username: str,
        password: str = "",
        description: str = "",
        confirm: bool = False,
        password_b64: str = "",
    ) -> str:
        """
        Crea un usuario local en la VM (requiere confirm).

        PASA preferiblemente `password_b64` (base64 del secreto en UTF-8):
        es el único modo que no expone el texto claro en la línea de comandos
        de ssh.exe. `password` en claro se acepta por compatibilidad, se
        convierte internamente a base64 y genera un aviso de seguridad, pero
        sigue siendo el método obsoleto: cualquier proceso local puede leer
        Win32_Process.CommandLine. El secreto nunca se registra en logs.
        """
        require_confirmation(confirm, "create_user")
        validate_not_empty(machine, "machine")
        validate_not_empty(username, "username")
        if password_b64:
            validate_not_empty(password_b64, "password_b64")
            try:
                base64.b64decode(password_b64.strip(), validate=True)
            except Exception:
                raise ValueError("password_b64 no es base64 válido.")
        elif password:
            validate_not_empty(password, "password")
        else:
            raise ValueError("Debe aportar 'password' o 'password_b64'.")
        data = get_machine(machine)

        esc_user = escape_ps_single_quote(username)
        esc_desc = escape_ps_single_quote(description)

        if password_b64:
            b64 = password_b64.strip()
        else:
            # Compat (USER DECISION 3.a): el claro se convierte a base64 para
            # que NUNCA viaje en claro por la línea de comandos de ssh.exe.
            # El código remoto decodifica UTF-8 ([Text.Encoding]::UTF8).
            logger.warning(PLAINTEXT_PASSWORD_WARNING)
            audit_log(
                "create_user",
                machine,
                f"password en claro (DEPRECADO, warning emitted) user={username}",
            )
            b64 = base64.b64encode(password.encode("utf-8")).decode("ascii")

        # Camino único: base64 -> SecureString en la VM, sin claro en argv.
        command = (
            f"$b64='{b64}'; "
            f"$secPw = ConvertTo-SecureString ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))) -AsPlainText -Force; "
            f"New-LocalUser -Name '{esc_user}' -Password $secPw "
            f"-FullName '{esc_user}' -Description '{esc_desc}' -PasswordNeverExpires; "
            f"Get-LocalUser -Name '{esc_user}' | "
            f"Select-Object Name,Enabled,PasswordRequired | ConvertTo-Json -Compress"
        )
        secrets = (b64,)

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )
        _redact_secrets(result, *secrets)

        audit_log("create_user", machine, f"created={esc_user}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def delete_user(machine: str, username: str, confirm: bool = False) -> str:
        """Elimina un usuario local de la VM."""
        require_confirmation(confirm, "delete_user")
        validate_not_empty(machine, "machine")
        validate_not_empty(username, "username")
        data = get_machine(machine)

        esc_user = escape_ps_single_quote(username)
        command = (
            f"Remove-LocalUser -Name '{esc_user}'; "
            f"if ($?) {{ Write-Output 'USER_DELETED_OK' }} else {{ Write-Output 'DELETE_FAILED' }}"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("delete_user", machine, f"deleted={username}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def list_groups(machine: str) -> str:
        """Lista los grupos locales de la VM."""
        validate_not_empty(machine, "machine")
        data = get_machine(machine)

        command = (
            "Get-LocalGroup | "
            "Select-Object Name,Description | "
            "ConvertTo-Json -Compress"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        if result["ok"] and result["stdout"].strip():
            try:
                parsed = json.loads(result["stdout"])
                if isinstance(parsed, dict):
                    result["stdout"] = json.dumps([parsed], ensure_ascii=False, indent=2)
            except json.JSONDecodeError:
                pass

        audit_log("list_groups", machine, "ok" if result["ok"] else "failed")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def add_user_to_group(
        machine: str,
        username: str,
        group: str,
        confirm: bool = False,
        acknowledge: bool = False,
        ack_text: str = "",
        echo_group: str = "",
    ) -> str:
        """
        Agrega un usuario a un grupo local (requiere confirm).

        Grupo privilegiado (Administrators, Domain Admins, ...): además de L1
        exige L2 ACK_IRREVERSIBLE con eco del grupo (acknowledge=true,
        ack_text='SE-QUE-ES-IRREVERSIBLE', echo_group=<el mismo grupo, con las
        mismas mayúsculas/minúsculas>); sin el
        L2 completo retorna dry_run sin tocar SSH.
        """
        require_confirmation(confirm, "add_user_to_group")
        validate_not_empty(machine, "machine")
        validate_not_empty(username, "username")
        validate_not_empty(group, "group")
        if _is_privileged_group(group):
            dry = _group_l2_dry_run(
                machine, group, confirm, acknowledge, ack_text, echo_group,
                "add_user_to_group",
            )
            if dry is not None:
                return dry
        data = get_machine(machine)

        esc_user = escape_ps_single_quote(username)
        esc_group = escape_ps_single_quote(group)
        command = (
            f"Add-LocalGroupMember -Group '{esc_group}' -Member '{esc_user}'; "
            f"if ($?) {{ Write-Output 'MEMBER_ADDED_OK' }} else {{ Write-Output 'ADD_FAILED' }}"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log(
            "add_user_to_group",
            machine,
            f"user={username} group={group} L2={_is_privileged_group(group)}",
        )
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def remove_user_from_group(
        machine: str,
        username: str,
        group: str,
        confirm: bool = False,
        acknowledge: bool = False,
        ack_text: str = "",
        echo_group: str = "",
    ) -> str:
        """
        Remueve un usuario de un grupo local (requiere confirm).

        Grupo privilegiado (Administrators, Domain Admins, ...): además de L1
        exige L2 ACK_IRREVERSIBLE con eco del grupo; sin el L2 completo
        retorna dry_run sin tocar SSH.
        """
        require_confirmation(confirm, "remove_user_from_group")
        validate_not_empty(machine, "machine")
        validate_not_empty(username, "username")
        validate_not_empty(group, "group")
        if _is_privileged_group(group):
            dry = _group_l2_dry_run(
                machine, group, confirm, acknowledge, ack_text, echo_group,
                "remove_user_from_group",
            )
            if dry is not None:
                return dry
        data = get_machine(machine)

        esc_user = escape_ps_single_quote(username)
        esc_group = escape_ps_single_quote(group)
        command = (
            f"Remove-LocalGroupMember -Group '{esc_group}' -Member '{esc_user}'; "
            f"if ($?) {{ Write-Output 'MEMBER_REMOVED_OK' }} else {{ Write-Output 'REMOVE_FAILED' }}"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log(
            "remove_user_from_group",
            machine,
            f"user={username} group={group} L2={_is_privileged_group(group)}",
        )
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def enable_user(machine: str, username: str, confirm: bool = False) -> str:
        """Habilita una cuenta de usuario local (requiere confirm)."""
        require_confirmation(confirm, "enable_user")
        validate_not_empty(machine, "machine")
        validate_not_empty(username, "username")
        data = get_machine(machine)

        esc_user = escape_ps_single_quote(username)
        command = (
            f"Enable-LocalUser -Name '{esc_user}'; "
            f"if ($?) {{ Write-Output 'USER_ENABLED_OK' }} else {{ Write-Output 'ENABLE_FAILED' }}"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("enable_user", machine, f"enabled={username}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def disable_user(machine: str, username: str, confirm: bool = False) -> str:
        """Deshabilita una cuenta de usuario local."""
        require_confirmation(confirm, "disable_user")
        validate_not_empty(machine, "machine")
        validate_not_empty(username, "username")
        data = get_machine(machine)

        esc_user = escape_ps_single_quote(username)
        command = (
            f"Disable-LocalUser -Name '{esc_user}'; "
            f"if ($?) {{ Write-Output 'USER_DISABLED_OK' }} else {{ Write-Output 'DISABLE_FAILED' }}"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("disable_user", machine, f"disabled={username}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)
