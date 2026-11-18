"""
core/constants.py - Constantes transversales del MCP.

Centraliza la taxonomía de seguridad de las herramientas MCP en TRES niveles
mutuamente excluyentes por diseño. `core/policy.py` es la capa que hace
efectivas estas listas (apply_policy): clasifica cada tool registrada, pone en
cuarentena las no declaradas y aplica el gate L1.

`core/config.py` re-exporta DESTRUCTIVE_TOOLS para compatibilidad con Fase 0.

Niveles (PLAN_DESARROLLO.md §3.1):
    L0 lectura      : READONLY_TOOLS. Solo leen; no exigen confirm.
    L1 destructivo  : DESTRUCTIVE_TOOLS. Mutan estado; exigen confirm=true.
    L2 irreversible : IRREVERSIBLE_TOOLS. Irreversibles o con corte-red;
                      exigen doble confirmación (confirm + acknowledge +
                      ack_text exacta + eco del objetivo).

INVARIANTE DE LA TAXONOMÍA
--------------------------
    * TODA tool registrada en FastMCP DEBE aparecer en una de las tres listas.
      Una tool no declarada es un agujero: core/policy.apply_policy la pone en
      CUARENTENA (la elimina del registro) en vez de dejarla pasar.
    * READONLY_TOOLS DEBE ser disjunta de DESTRUCTIVE_TOOLS y de
      IRREVERSIBLE_TOOLS: una tool de lectura jamás puede exigir confirmación
      (rompería el modo read-only) y una tool mutante jamás puede declararse
      de lectura (sería un agujero). Se verifica al importar este módulo.
    * Excepción documentada y deliberada al "exactamente una": las tools de
      cambio de red (set_ip_address*, set_dns_server*) están en DESTRUCTIVE_TOOLS
      (legado, tests y is_destructive()) Y en IRREVERSIBLE_TOOLS (su gate real
      es L2 ACK_SSH con preflight). El solapamiento es intencionado y
      core/policy.tool_policy() lo resuelve con PRECEDENCIA L2: la clasificación
      más restrictiva siempre gana.
"""

# =============================================================================
# NIVEL L0 - HERRAMIENTAS DE SOLO LECTURA (sin confirmación)
# -----------------------------------------------------------------------------
# Enumeradas leyendo tools/, tools/linux/, tools/windows/ y tools/workflows/:
# solo ejecutan comandos de consulta (Get-*, list*, ip addr, systemctl
# status, auditctl -l, testparm -s, cat/ls, ping, journalctl, gpresult...).
# Ninguna acepta un parámetro `confirm` y ninguna modifica estado remoto ni
# local. Una tool mutante listada aquí sería un agujero de seguridad.
# =============================================================================

READONLY_TOOLS: frozenset = frozenset({
    # --- Conectividad / contexto local (sin SSH) ---
    "list_machines",
    "machine_profile",
    "test_ssh",
    "check_reachability",
    # --- AD: lectura (Get-AD*, Get-ADDomain/Forest) ---
    "ad_check_prereq",
    "ad_get_domain",
    "ad_list_computers",
    "ad_list_groups",
    "ad_list_ou",
    "ad_list_users",
    # --- DNS: lectura ---
    "dns_list_records",
    "dns_list_zones",
    "dns_test_resolution",
    # --- File server: lectura (Get-SmbShare, Get-Acl, Test-Path UNC) ---
    "share_get_effective",
    "share_list",
    "share_test_from_client",
    # --- Auditoría / GPO / logs Windows ---
    "get_audit_policy",
    "get_event_logs",
    "get_gpo_report",
    "get_logs",
    "get_security_events",
    "get_system_event_logs",
    # --- Sistema / discos / software / entorno ---
    "get_disk_info",
    "get_environment_vars",
    "get_hotfixes",
    "get_installed_software",
    "get_system_info",
    "get_password_policy",
    # --- Red ---
    "get_dns_cache",
    "get_network_config",
    "get_firewall_rules",
    "network_preflight",
    # --- Servicios / procesos / tareas ---
    "get_service_status",
    "get_process_detail",
    "get_task_detail",
    "list_processes",
    "list_services",
    "list_scheduled_tasks",
    # --- Archivos ---
    "list_directory",
    "read_file",
    # --- Usuarios / grupos / seguridad ---
    "list_groups",
    "list_users",
    "list_shared_folders",
    # --- Linux: sistema / diagnóstico ---
    "get_disk_info_linux",
    "get_environment_vars_linux",
    "get_firewall_rules_linux",
    "get_firewall_status_linux",
    "get_installed_software_linux",
    "get_system_info_linux",
    "get_password_policy_linux",
    # --- Linux: red / DNS ---
    "get_dns_cache_linux",
    "get_network_config_linux",
    "netplan_get_linux",
    "netplan_list_files_linux",
    # --- Linux: servicios / procesos / tareas / logs ---
    "get_event_logs_linux",
    "get_journal_linux",
    "get_logs_linux",
    "get_process_detail_linux",
    "get_service_status_linux",
    "get_task_detail_linux",
    "list_processes_linux",
    "list_scheduled_tasks_linux",
    "list_services_linux",
    # --- Linux: archivos ---
    "list_directory_linux",
    "read_file_linux",
    # --- Linux: usuarios / grupos / shares ---
    "get_user_linux",
    "list_groups_linux",
    "list_users_linux",
    "list_shared_folders_linux",
    "samba_list_shares_linux",
    # --- Linux: identidad AD ---
    "realm_check_linux",
    # --- Linux: auditoría ---
    "get_auditd_rules_linux",
    # --- Workflows compuestos de solo lectura ---
    "check_domain_health",
    "collect_evidence",
})


# =============================================================================
# NIVEL L1 - HERRAMIENTAS DESTRUCTIVAS (exigen confirm=true)
# -----------------------------------------------------------------------------
# Mutan estado en la VM o en el host. Ninguna es irreversible por sí misma
# (eso es L2), pero todas exigen confirmación explícita del llamante.
# core/policy._wrap_l1 envuelve tool.fn para rechazar la llamada si el
# llamante no envía confirm=true; la tool sigue haciendo su propio
# require_confirmation() interno (doble barrera).
# =============================================================================

_DESTRUCTIVE_WINDOWS = frozenset({
    "run_command",
    "run_powershell_script",
    "set_ip_address",
    "set_dns_server",
    "delete_user",
    "kill_process",
    "stop_service",
    "disable_user",
    "delete_scheduled_task",
    "remove_user_from_group",
    "disable_firewall_rule",
    "write_file",
    "create_user",
    "add_user_to_group",
    "set_environment_var",
    "set_password_policy",
    "open_firewall_port",
    "enable_firewall_rule",
    "create_shared_folder",
    "create_scheduled_task",
})

# Equivalentes Linux (sufijo _linux; run_powershell_script -> run_bash_script_linux).
_DESTRUCTIVE_LINUX = frozenset({
    "run_command_linux",
    "run_bash_script_linux",
    "set_ip_address_linux",
    "set_dns_server_linux",
    "delete_user_linux",
    "kill_process_linux",
    "stop_service_linux",
    "disable_user_linux",
    "delete_scheduled_task_linux",
    "remove_user_from_group_linux",
    "disable_firewall_rule_linux",
    "write_file_linux",
    "create_user_linux",
    "add_user_to_group_linux",
    "set_environment_var_linux",
    "set_password_policy_linux",
    "open_firewall_port_linux",
    "enable_firewall_rule_linux",
    "create_shared_folder_linux",
    "create_scheduled_task_linux",
})

# MUTADORES L1 (Fase 3): declarados aquí para que la taxonomía sea completa y
# apply_policy los envuelva con el gate L1, que rechaza la llamada si el
# llamante no envía confirm=true. Hoy TODOS aceptan `confirm` y llaman a
# require_confirmation() por su cuenta (doble barrera): start/restart_service,
# enable_user, flush_dns y sus equivalentes Linux ya no son un hueco. Los que
# ya venían con el parámetro (upload/download_file) quedan cubiertos por el
# wrapper sin cambiar su firma. core/policy sigue detectando tools que no
# pueden recibir el flag y NO las envuelve (bricks_tool-free + advertencia en
# el reporte) por si se reintrodujera alguna; hoy PolicyReport.ungated_l1 está
# vacío.
_DESTRUCTIVE_UNGATED_WINDOWS = frozenset({
    "start_service",
    "restart_service",
    "enable_user",
    "flush_dns",
    "upload_file",
    "download_file",
})

_DESTRUCTIVE_UNGATED_LINUX = frozenset({
    "start_service_linux",
    "restart_service_linux",
    "enable_user_linux",
    "flush_dns_linux",
    "upload_file_linux",
    "download_file_linux",
    "set_password_expiry_linux",
})

DESTRUCTIVE_TOOLS: frozenset = (
    _DESTRUCTIVE_WINDOWS
    | _DESTRUCTIVE_LINUX
    | _DESTRUCTIVE_UNGATED_WINDOWS
    | _DESTRUCTIVE_UNGATED_LINUX
)


# =============================================================================
# NIVEL L2 - HERRAMIENTAS IRREVERSIBLES / CON CORTE-RED
# -----------------------------------------------------------------------------
# Doble confirmación obligatoria: confirm=true + acknowledge=true +
# ack_text EXACTA (ACK_IRREVERSIBLE / ACK_SSH / ACK_ROLES) + eco idéntico del
# objetivo. Si falta algo la tool RETORNA un bloque dry_run (no lanza), así que
# core/policy NO añade wrapper a L2: la herramienta ya es su propia puerta.
# ntfs_grant vive aquí y NO en DESTRUCTIVE_TOOLS (comparten el gate ACK_*).
# =============================================================================

IRREVERSIBLE_TOOLS: frozenset = frozenset({
    # Bosque/dominio y roles (Fase 2).
    "ad_install_forest",
    "ad_install_roles",
    "ad_restart_after_promote",
    # Unión a dominio (alias ad_join_domain, tools/windows/ad_org.py).
    "ad_join_domain",
    # Red con riesgo de corte SSH (Fase 4).
    "set_ip_address",
    "set_ip_address_linux",
    "set_dns_server",
    "set_dns_server_linux",
    "netplan_set_linux",
    "netplan_apply_linux",
    # Identidad Linux unida a dominio.
    "realm_join_linux",
    "realm_leave_linux",
    # File server (share + NTFS).
    "share_create",
    "ntfs_grant",
    "samba_create_share_linux",
    # AD: crean estado en el directorio.
    "ad_create_ou",
    "ad_create_group",
    "ad_create_user",
    "ad_create_computer",
    "ad_set_password",
    # --- Completado en Fase 3: toda tool mutante ausente antes ---
    # AD: cuentas y membresías (mismo gate ACK_IRREVERSIBLE que las de arriba).
    "ad_enable_user",
    "ad_disable_user",
    "ad_add_group_member",
    "ad_remove_group_member",
    # DNS autoritativo: escritura de zona (idempotente pero persistente).
    "dns_add_a_record",
    "dns_delete_record",
    # Shares SMB: ACL de share (mismo gate ACK_IRREVERSIBLE que ntfs_grant).
    "share_grant_access",
    "share_revoke_access",
    # Samba: permisos de rutas de un share.
    "samba_set_perms_linux",
    # Contraseñas.
    "set_password_linux",
    # Auditoría: auditpol /set (ACK_IRREVERSIBLE + aviso GPO).
    "enable_audit_subcategory",
    # Workflows compuestos L2 (Fase 5).
    "provision_org",
    "publish_share",
})


# =============================================================================
# CHEQUEO DEL INVARIANTE (fail-fast en tiempo de import)
# -----------------------------------------------------------------------------
# Si READONLY_TOOLS solapara con DESTRUCTIVE/IRREVERSIBLE habría una tool
# declarada a la vez "no requiere confirm" y "exige confirm": el modo
# read-only la borraría y el gate L1 jamás podría aplicarse. Es un error de
# clasificación, no un caso válido -> hay que romper el arranque.
# =============================================================================

_l0_conflicts = (
    READONLY_TOOLS & DESTRUCTIVE_TOOLS
) | (READONLY_TOOLS & IRREVERSIBLE_TOOLS)
if _l0_conflicts:  # pragma: no cover - solo alcanzable con un constants roto
    raise AssertionError(
        "Taxonomía de seguridad incoherente: estas tools están declaradas a la "
        f"vez como L0 (lectura) y como L1/L2 (gated): {sorted(_l0_conflicts)}. "
        "Una tool de lectura nunca puede exigir confirmación y una mutante "
        "nunca puede declararse de lectura."
    )


# =============================================================================
# PREVENCIÓN DE SELF-HOST (Fase 1)
# =============================================================================

# Valores literales que NUNCA pueden ser un objetivo remoto válido: apuntan a la
# máquina que ejecuta el MCP. La comparación se hace SIEMPRE en minúsculas
# (core.config._assert_not_self_host normaliza con .lower()); no se replican
# las variantes de mayúsculas aquí.
FORBIDDEN_HOST_LITERALS: frozenset = frozenset({
    "localhost",
    "127.0.0.1",
    "::1",
    "0.0.0.0",
    "::",
    "0.0.0.0.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "localhost.localdomain",
    "host.docker.internal",
})

# Mensaje único de rechazo para objetivos que resuelven a la máquina host.
REFUSAL_SELF_HOST = (
    "Objetivo rechazado por política de seguridad: '{host}' resuelve a la "
    "MÁQUINA HOST. Este MCP solo administra VMs remotas; apuntar a localhost "
    "o a una IP local convertiría las herramientas remotas en ejecución de "
    "comandos sobre tu propio equipo. Configura en config/machines.json un "
    "alias/IP de la VM objetivo."
)

# Servicios que nunca deben detenerse: detenerlos deja el host sin defensa,
# sin red y sin acceso (Fase 3). Comparación case-insensitive.
CRITICAL_SERVICES_DENYLIST: frozenset = frozenset({
    "WinDefend",
    "WscSvc",
    "MpsSvc",
    "BFE",
    "SecurityHealthService",
    "TrustedInstaller",
    "RpcSs",
    "DcomLaunch",
    "LsaIso",
    "RemoteRegistry",
})

# Procesos que nunca deben matarse: matarlos deja el host inservible o
# inaccesible (Fase 3). Comparación case-insensitive.
CRITICAL_PROCESSES_DENYLIST: frozenset = frozenset({
    "csrss",
    "winlogon",
    "lsass",
    "services",
    "MsMpEng",
    "smartscreen",
    "SecurityHealthService",
    "LsaIso",
    "registry",
})

# ---------------------------------------------------------------------------
# EQUIVALENTES LINUX - denylists SEPARADAS, NO reutilizar las de Windows
# ---------------------------------------------------------------------------
# ARRIBA viven nombres de servicios y procesos de Windows (WinDefend, MpsSvc,
# lsass, csrss...); NO existen en una VM Linux, así que protejerlos allí no
# protege nada real: sin estas listas, sshd, systemd, NetworkManager o dbus
# quedaban matables sin restricción y una sola llamada dejaba la VM sin
# acceso por SSH.
# Cada módulo Linux (tools/linux/services.py, tools/linux/processes.py) DEBE
# importar SU lista de este bloque. Reutilizar CRITICAL_SERVICES_DENYLIST /
# CRITICAL_PROCESSES_DENYLIST en Linux es un agujero de seguridad.
# Comparación case-insensitive.

# Unidades systemd que nunca deben detenerse: matarlas deja la VM sin red,
# sin resolución de nombres, sin bus de mensajes o sin acceso SSH (Fase 3).
# Se incluyen las variantes CON y SIN el sufijo ".service" porque systemctl
# acepta ambas y `systemctl stop sshd.service` debe refusarse igual que
# `systemctl stop sshd`.
CRITICAL_SERVICES_LINUX_DENYLIST: frozenset = frozenset({
    "sshd",
    "ssh",
    "sshd.service",
    "ssh.service",
    "systemd",
    "systemd.service",
    "systemd-networkd",
    "systemd-networkd.service",
    "systemd-networkd-wait-online",
    "systemd-networkd-wait-online.service",
    "systemd-resolved",
    "systemd-resolved.service",
    "systemd-journald",
    "systemd-journald.service",
    "NetworkManager",
    "NetworkManager.service",
    "NetworkManager-wait-online",
    "NetworkManager-wait-online.service",
    "dbus",
    "dbus.service",
    "dbus-broker",
    "dbus-broker.service",
    "polkit",
    "polkit.service",
    "cron",
    "cron.service",
})

# Procesos que nunca deben matarse: matarlos deja la VM inservible o
# inaccesible. Incluye el PID 1 (init/systemd): un "1" suelto debe refusarse
# ANTES de que el llamador lo interprete como PID, porque matarlo borra la
# sesión y deja la VM en panic. Los kworker/uXX:N son hilos de kernel: hay
# decenas y cada uno debe caer por separado al matar el kworker padre.
CRITICAL_PROCESSES_LINUX_DENYLIST: frozenset = frozenset({
    "1",
    "systemd",
    "sshd",
    "sshd-session",
    "dbus-daemon",
    "dbus-broker",
    "NetworkManager",
    "polkitd",
    "rsyslogd",
    "systemd-journald",
    "systemd-networkd",
    "systemd-resolved",
    "kthreadd",
    "ksoftirqd",
    "init",
    "kworker",
    "kworker/u16:0",
})

# Grupos cuyos miembros ya tienen privilegios elevados: retirar a un usuario de
# aquí es una operación de riesgo máximo y requiere confirmación explícita
# (Fase 3). Comparación case-insensitive.
PRIVILEGED_GROUPS: frozenset = frozenset({
    "Administrators",
    "Domain Admins",
    "Backup Operators",
    "Remote Desktop Users",
    "Enterprise Admins",
    "Domain Controllers",
})
