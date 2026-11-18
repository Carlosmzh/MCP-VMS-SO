"""
tools/network.py - Configuración de red.

Proporciona herramientas para gestionar IPs, DNS, firewall
y configuración de red en VMs Windows.
"""

import json
import logging

from core.config import get_machine
from core.ps_escape import escape_ps_single_quote
from core.ssh import build_ssh_args, run_process, clean_output
from core.validation import validate_not_empty, require_confirmation
from core.security_gate import require_double_confirm, ACK_SSH
from core.validators import (
    validate_dns_ip,
    validate_gateway_in_subnet,
    validate_ip,
    validate_prefix,
)

from .network_safe import (
    POST_CHECK_HINT,
    SSH_CUT_WARNING,
    SNAPSHOT_REMINDER,
    build_preflight,
)

mcp = None

logger = logging.getLogger(__name__)

# Protocolos válidos para New-NetFirewallRule. Allowlist en RUNTIME (no
# Literal en la firma) para no cambiar el esquema MCP de la herramienta.
ALLOWED_FIREWALL_PROTOCOLS = frozenset({"TCP", "UDP", "ICMPv4", "ICMPv6"})

# Nombres que parecen perfiles base de Windows Firewall (Domain/Private/Public).
# Enable-/Disable-NetFirewallRule solo opera sobre REGLAS (objetos
# NetFirewallRule), nunca sobre los perfiles base: desactivar un perfil entero
# requiere Set-NetFirewallProfile / netsh advfirewall, que esta tool no expone.
# Se rechazan igualmente para que el agente no crea haber (des)activado un
# perfil cuando en realidad no habría tocado ningún objeto.
_FIREWALL_PROFILE_ALIASES = frozenset({
    "all",
    "allprofiles",
    "all profiles",
    "domain",
    "domain profile",
    "private",
    "private profile",
    "public",
    "public profile",
    "todas",
    "todos los perfiles",
    "dominio",
    "privado",
    "publico",
    "público",
})


def _assert_not_firewall_profile(name: str, tool: str) -> None:
    """Rechaza nombres que son alias de perfiles base del firewall."""
    if str(name).strip().lower() in _FIREWALL_PROFILE_ALIASES:
        raise ValueError(
            f"'{name}' parece un PERFIL base de Windows Firewall "
            "(Domain/Private/Public), no una regla. Esta tool solo opera sobre "
            f"reglas. Para cambiar un perfil usa la consola/GP del servidor; "
            f"'{tool}' no puede desactivarlo."
        )


def _parse_interface_snapshot(snapshot: dict) -> tuple[dict, list[dict]]:
    """
    Convierte la salida del snapshot (JSON de PowerShell) en
    (adapter_dict, [addresses]). Objeto único o array; vacío/inválido ->
    ({}, []). No lanza.
    """
    text = str(snapshot.get("stdout") or "").strip()
    if not text:
        return {}, []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {}, []
    if not isinstance(parsed, dict):
        return {}, []
    adapter = parsed.get("Adapter")
    if isinstance(adapter, list):
        adapter = adapter[0] if adapter else None
    adapter = adapter if isinstance(adapter, dict) else {}
    raw_addrs = parsed.get("Addresses")
    if isinstance(raw_addrs, dict):
        raw_addrs = [raw_addrs]
    addresses = [a for a in (raw_addrs or []) if isinstance(a, dict)]
    return adapter, addresses


def _build_rollback_command(
    esc_iface: str,
    new_ip: str,
    addresses: list[dict],
) -> str:
    """
    Comando PowerShell listo para revertir: quita la IP nueva y restaura
    cada dirección previa de la interfaz.
    """
    parts = [
        f"Remove-NetIPAddress -InterfaceAlias '{esc_iface}' "
        f"-IPAddress '{escape_ps_single_quote(new_ip)}' -Confirm:$false -ErrorAction SilentlyContinue"
    ]
    for addr in addresses:
        ip_value = str(addr.get("IPAddress", "")).strip()
        if not ip_value:
            continue
        try:
            length = int(addr.get("PrefixLength", 0))
        except (TypeError, ValueError):
            continue
        cmd_restore = (
            f"New-NetIPAddress -InterfaceAlias '{esc_iface}' "
            f"-IPAddress '{escape_ps_single_quote(ip_value)}' -PrefixLength {length} "
            f"-ErrorAction SilentlyContinue"
        )
        parts.append(cmd_restore)
    return "; ".join(parts)


def _parse_dns_snapshot(snapshot: dict) -> tuple[dict, dict, list[str]]:
    """
    Convierte la salida del snapshot DNS (JSON de PowerShell) en
    (adapter_dict, ip_interface_dict, [servidores_dns_previos]). Objeto
    único o array; vacío/inválido -> ({}, {}, []). No lanza.

    Es el equivalente DNS de _parse_interface_snapshot: mismo criterio
    (el primer objeto si PowerShell devuelve un array), pero aplanando
    ServerAddresses a una lista de IPs sin duplicados ni vacíos.
    """
    text = str(snapshot.get("stdout") or "").strip()
    if not text:
        return {}, {}, []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {}, {}, []
    if not isinstance(parsed, dict):
        return {}, {}, []
    adapter = parsed.get("Adapter")
    if isinstance(adapter, list):
        adapter = adapter[0] if adapter else None
    adapter = adapter if isinstance(adapter, dict) else {}
    ip_interface = parsed.get("IpInterface")
    if isinstance(ip_interface, list):
        ip_interface = ip_interface[0] if ip_interface else None
    ip_interface = ip_interface if isinstance(ip_interface, dict) else {}
    raw_dns = parsed.get("Dns")
    if isinstance(raw_dns, dict):
        raw_dns = [raw_dns]
    servers: list[str] = []
    for row in (raw_dns or []):
        if not isinstance(row, dict):
            continue
        raw_servers = row.get("ServerAddresses")
        if isinstance(raw_servers, str):
            raw_servers = [raw_servers]
        for item in (raw_servers or []):
            value = str(item).strip()
            if value and value not in servers:
                servers.append(value)
    return adapter, ip_interface, servers


def _build_dns_rollback_command(
    esc_iface: str,
    previous_servers: list[str],
    from_dhcp: bool = False,
) -> str:
    """
    Comando PowerShell listo para revertir el DNS de una interfaz.

    Si la configuración previa venía heredada de DHCP (o no había servidores
    anteriores), devuelve 'ipconfig /dns <alias> reset' para volver al estado
    heredado en vez de anclar IPs estáticas. Si era estática, restaura la
    lista previa con Set-DnsClientServerAddress. En ambos casos vacía la
    caché para que no queden respuestas del DNS roto.
    """
    if from_dhcp or not previous_servers:
        return f"ipconfig /dns '{esc_iface}' reset; Clear-DnsClientCache"
    joined = ",".join(escape_ps_single_quote(s) for s in previous_servers)
    return (
        f"Set-DnsClientServerAddress -InterfaceAlias '{esc_iface}' "
        f"-ServerAddresses ('{joined}' -split ','); "
        "Clear-DnsClientCache"
    )


from core.audit import audit_log


def register(mcp_instance):
    """Registra las herramientas de red con el servidor MCP."""
    global mcp
    mcp = mcp_instance

    @mcp.tool()
    def get_network_config(machine: str) -> str:
        """Muestra la configuración de red de la VM (interfaces, IPs, DNS, gateway)."""
        validate_not_empty(machine, "machine")
        data = get_machine(machine)

        command = (
            "Get-NetIPConfiguration | "
            "Select-Object InterfaceAlias,IPv4Address,IPv4DefaultGateway,DnsServer | "
            "ConvertTo-Json -Depth 3 -Compress"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("get_network_config", machine, "ok" if result["ok"] else "failed")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def set_ip_address(
        machine: str,
        interface: str,
        ip_address: str,
        prefix_length: int,
        default_gateway: str = "",
        confirm: bool = False,
        acknowledge: bool = False,
        ack_text: str = "",
        echo_confirm: str = "",
    ) -> str:
        """
        Cambia la IP estática de una interfaz de red.
        La interfaz es el nombre de la interfaz (ej: 'Ethernet', 'Wi-Fi').

        L2 ACK_SSH con eco de la IP nueva (Fase 4): exige confirm=true +
        acknowledge=true + ack_text='SE-QUE-PUEDO-PERDER-SSH' + eco de
        ip_address en echo_confirm. Sin L2 completo retorna dry_run con
        preflight (sin SSH).

        Con el L2 completo: 1) lee y devuelve la config ACTUAL de la interfaz
        (previous_config), 2) verifica que el alias exista y esté Up, 3) borra
        solo las direcciones IPv4 de esa interfaz (antes borraba TODAS, IPv6
        incluidas) y añade la nueva, 4) devuelve un comando de ROLLBACK listo
        para ejecutar.
        """
        validate_not_empty(machine, "machine")
        validate_not_empty(interface, "interface")
        validate_not_empty(ip_address, "ip_address")
        validate_ip(ip_address.strip())
        validate_prefix(prefix_length)
        prefix = int(prefix_length)  # type: ignore[arg-type]
        if default_gateway:
            validate_ip(default_gateway.strip())

        preflight = build_preflight(
            new_ip=ip_address.strip(),
            prefix=prefix,
            gateway=default_gateway.strip() if default_gateway else "",
        )

        gate = require_double_confirm(
            confirm,
            acknowledge,
            ack_text,
            ACK_SSH,
            echo_confirm,
            ip_address.strip(),
            "set_ip_address",
        )
        if not gate["ok"]:
            audit_log("set_ip_address", machine, "dry_run L2 incompleto")
            return json.dumps(
                {
                    **gate,
                    "tool": "set_ip_address",
                    "machine": machine,
                    "preflight": preflight,
                    "warning": gate["warning"] + " " + SSH_CUT_WARNING,
                    "snapshot_reminder": SNAPSHOT_REMINDER,
                },
                ensure_ascii=False,
                indent=2,
            )

        if default_gateway:
            # Con L2 completo el gateway fuera de subred bloquea (brick).
            validate_gateway_in_subnet(
                ip_address.strip(), prefix, default_gateway.strip()
            )

        data = get_machine(machine)

        esc_iface = escape_ps_single_quote(interface)

        # Paso 1: foto real de la interfaz ANTES de tocar nada.
        snapshot_command = (
            f"$a=Get-NetAdapter -Name '{esc_iface}' -ErrorAction SilentlyContinue "
            "| Select-Object Name,Status,InterfaceIndex,InterfaceDescription,MacAddress; "
            f"$i=Get-NetIPAddress -InterfaceAlias '{esc_iface}' -ErrorAction SilentlyContinue "
            "| Select-Object IPAddress,PrefixLength,AddressFamily; "
            "[pscustomobject]@{Adapter=$a; Addresses=$i} "
            "| ConvertTo-Json -Depth 4 -Compress"
        )
        snapshot = run_process(
            build_ssh_args(data["ssh_host"], snapshot_command),
            timeout=30,
        )
        adapter, previous_addresses = _parse_interface_snapshot(snapshot)

        # Paso 2: el alias debe existir y estar Up (si no, no se toca nada).
        if not snapshot["ok"]:
            raise ValueError(
                f"No se pudo leer la configuración de la interfaz "
                f"{interface!r} en {machine}: {snapshot.get('stderr', '').strip()}. "
                "No se ha modificado nada."
            )
        if not adapter:
            raise ValueError(
                f"La interfaz {interface!r} no existe en {machine}. "
                "Usa get_network_config para ver los alias válidos. "
                "No se ha modificado nada."
            )
        adapter_status = str(adapter.get("Status", "")).strip() or "desconocido"
        if adapter_status.lower() != "up":
            raise ValueError(
                f"La interfaz {interface!r} está en estado {adapter_status!r}, "
                "no 'Up'. Cambiar la IP con la interfaz caída la deja sin red. "
                "Levántala primero (Enable-NetAdapter) y reintenta. "
                "No se ha modificado nada."
            )

        previous_config = {
            "adapter": adapter,
            "addresses": previous_addresses,
        }

        # Paso 3: solo se borran las direcciones IPv4 (antes: todas, IPv6
        # incluidas). Si ya existe la IP pedida, se reemplaza por esa misma.
        same_ip = [
            a for a in previous_addresses
            if str(a.get("IPAddress", "")).strip() == ip_address.strip()
        ]
        if same_ip:
            parts = [
                f"Remove-NetIPAddress -InterfaceAlias '{esc_iface}' "
                f"-IPAddress '{escape_ps_single_quote(ip_address.strip())}' "
                f"-Confirm:$false -ErrorAction SilentlyContinue"
            ]
        else:
            parts = [
                f"Remove-NetIPAddress -InterfaceAlias '{esc_iface}' "
                f"-AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue"
            ]

        cmd_add = f"New-NetIPAddress -InterfaceAlias '{esc_iface}' -IPAddress '{escape_ps_single_quote(ip_address.strip())}' -PrefixLength {prefix}"
        if default_gateway:
            cmd_add += f" -DefaultGateway '{escape_ps_single_quote(default_gateway.strip())}'"
        parts.append(cmd_add)

        command = "; ".join(parts)

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("set_ip_address", machine, f"interface={interface} ip={ip_address} L2-ACK-SSH")
        out = clean_output(result)
        out["previous_config"] = previous_config
        out["rollback_command"] = _build_rollback_command(
            esc_iface, ip_address.strip(), previous_addresses
        )
        out["rollback_hint"] = (
            "Si pierdes SSH, ejecuta rollback_command por consola de la VM "
            "(snapshot de VirtualBox recomendado antes de aplicar)."
        )
        out["post_check_hint"] = POST_CHECK_HINT
        return json.dumps(out, ensure_ascii=False, indent=2)

    @mcp.tool()
    def set_dns_server(
        machine: str,
        interface: str,
        dns_server: str,
        confirm: bool = False,
        acknowledge: bool = False,
        ack_text: str = "",
        echo_confirm: str = "",
    ) -> str:
        """Cambia el servidor DNS de una interfaz de red.

        L2 ACK_SSH con eco del DNS (Fase 4): exige confirm=true +
        acknowledge=true + ack_text='SE-QUE-PUEDO-PERDER-SSH' + eco de
        dns_server en echo_confirm. Sin L2 completo retorna dry_run con
        preflight (sin SSH).

        Con el L2 completo: 1) lee y devuelve la config DNS ACTUAL de la
        interfaz (previous_config), 2) verifica que el alias exista y esté
        Up, 3) aplica el DNS nuevo y 4) devuelve un comando de ROLLBACK
        listo para ejecutar. Un DNS mal puesto rompe la resolución de
        nombres (incluidas las búsquedas del DC de las que depende el
        resto de herramientas), así que el llamante siempre recibe cómo
        deshacerlo.
        """
        validate_not_empty(machine, "machine")
        validate_not_empty(interface, "interface")
        validate_not_empty(dns_server, "dns_server")
        validate_dns_ip(dns_server.strip())

        preflight = build_preflight(new_dns=dns_server.strip())

        gate = require_double_confirm(
            confirm,
            acknowledge,
            ack_text,
            ACK_SSH,
            echo_confirm,
            dns_server.strip(),
            "set_dns_server",
        )
        if not gate["ok"]:
            audit_log("set_dns_server", machine, "dry_run L2 incompleto")
            return json.dumps(
                {
                    **gate,
                    "tool": "set_dns_server",
                    "machine": machine,
                    "preflight": preflight,
                    "warning": gate["warning"] + " " + SSH_CUT_WARNING,
                    "snapshot_reminder": SNAPSHOT_REMINDER,
                },
                ensure_ascii=False,
                indent=2,
            )

        data = get_machine(machine)

        esc_iface = escape_ps_single_quote(interface)

        # Paso 1: foto real del DNS de la interfaz ANTES de tocar nada.
        snapshot_command = (
            f"$a=Get-NetAdapter -Name '{esc_iface}' -ErrorAction SilentlyContinue "
            "| Select-Object Name,Status,InterfaceIndex,InterfaceDescription,MacAddress; "
            "$idx=($a | Select-Object -First 1).InterfaceIndex; "
            f"$d=Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 "
            "-ErrorAction SilentlyContinue "
            "| Select-Object InterfaceAlias,InterfaceIndex,ServerAddresses; "
            "if(-not $d){ "
            f"$d=Get-DnsClientServerAddress -InterfaceAlias '{esc_iface}' "
            "-AddressFamily IPv4 -ErrorAction SilentlyContinue "
            "| Select-Object InterfaceAlias,InterfaceIndex,ServerAddresses }; "
            f"$i=Get-NetIPInterface -InterfaceAlias '{esc_iface}' -AddressFamily IPv4 "
            "-ErrorAction SilentlyContinue "
            "| Select-Object InterfaceAlias,InterfaceIndex,Dhcp,ConnectionState; "
            "[pscustomobject]@{Adapter=$a; IpInterface=$i; Dns=$d} "
            "| ConvertTo-Json -Depth 4 -Compress"
        )
        snapshot = run_process(
            build_ssh_args(data["ssh_host"], snapshot_command),
            timeout=30,
        )
        adapter, ip_interface, previous_servers = _parse_dns_snapshot(snapshot)

        # Paso 2: el alias debe existir y estar Up (si no, no se toca nada).
        if not snapshot["ok"]:
            raise ValueError(
                f"No se pudo leer la configuración DNS de la interfaz "
                f"{interface!r} en {machine}: {snapshot.get('stderr', '').strip()}. "
                "No se ha modificado nada."
            )
        if not adapter:
            raise ValueError(
                f"La interfaz {interface!r} no existe en {machine}. "
                "Usa get_network_config para ver los alias válidos. "
                "No se ha modificado nada."
            )
        adapter_status = str(adapter.get("Status", "")).strip() or "desconocido"
        if adapter_status.lower() != "up":
            raise ValueError(
                f"La interfaz {interface!r} está en estado {adapter_status!r}, "
                "no 'Up'. Cambiar el DNS con la interfaz caída deja la VM sin "
                "resolución de nombres. Levántala primero (Enable-NetAdapter) "
                "y reintenta. No se ha modificado nada."
            )

        # El DNS previo venía de DHCP si así lo indica la interfaz (o si no
        # hay servidores previos: no hay lista estática que restaurar).
        dhcp = ip_interface.get("Dhcp")
        from_dhcp = bool(previous_servers) and str(dhcp).strip().lower() == "enabled"
        dns_source = (
            "dhcp" if from_dhcp else ("static" if previous_servers else "unknown")
        )

        previous_config = {
            "adapter": adapter,
            "ip_interface": ip_interface,
            "dns_servers": previous_servers,
            "dns_source": dns_source,
        }

        # Paso 3: se aplica el DNS pedido sobre la interfaz validada.
        esc_dns = escape_ps_single_quote(dns_server.strip())
        command = (
            f"Set-DnsClientServerAddress -InterfaceAlias '{esc_iface}' "
            f"-ServerAddresses '{esc_dns}'"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log(
            "set_dns_server",
            machine,
            f"interface={interface} dns={dns_server} "
            f"prev_dns={'/'.join(previous_servers) or dns_source} L2-ACK-SSH",
        )
        out = clean_output(result)
        out["previous_config"] = previous_config
        out["rollback_command"] = _build_dns_rollback_command(
            esc_iface, previous_servers, from_dhcp
        )
        out["rollback_hint"] = (
            "Si pierdes SSH o el dominio deja de resolver, ejecuta "
            "rollback_command por consola de la VM (snapshot de VirtualBox "
            "recomendado antes de aplicar)."
        )
        out["post_check_hint"] = POST_CHECK_HINT
        return json.dumps(out, ensure_ascii=False, indent=2)

    @mcp.tool()
    def get_dns_cache(machine: str) -> str:
        """Muestra la cache DNS de la VM."""
        validate_not_empty(machine, "machine")
        data = get_machine(machine)

        command = (
            "Get-DnsClientCache | "
            "Select-Object Entry,RecordName,Data,Type | "
            "ConvertTo-Json -Compress"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("get_dns_cache", machine, "ok" if result["ok"] else "failed")
        return json.dumps(clean_output(result, 30000), ensure_ascii=False, indent=2)

    @mcp.tool()
    def flush_dns(machine: str, confirm: bool = False) -> str:
        """Limpia la cache DNS de la VM (requiere confirm)."""
        require_confirmation(confirm, "flush_dns")
        validate_not_empty(machine, "machine")
        data = get_machine(machine)

        command = "Clear-DnsClientCache; Write-Output 'DNS_CACHE_FLUSHED'"

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("flush_dns", machine, "ok" if result["ok"] else "failed")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def get_firewall_rules(machine: str, profile: str = "Any") -> str:
        """
        Lista reglas de firewall de la VM.
        Profile puede ser: Any, Domain, Private, Public.
        """
        validate_not_empty(machine, "machine")
        data = get_machine(machine)

        valid_profiles = ("Any", "Domain", "Private", "Public")
        if profile not in valid_profiles:
            raise ValueError(
                f"profile no válido: {profile!r}. Valores válidos: {', '.join(valid_profiles)}."
            )

        profile_arg = "" if profile == "Any" else f" -Profile {profile}"
        command = (
            f"Get-NetFirewallRule -Direction Inbound -Enabled True "
            f"-Action Allow{profile_arg} | "
            f"Select-Object Name,DisplayName,Direction,Action,Profile | "
            f"ConvertTo-Json -Compress"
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

        audit_log("get_firewall_rules", machine, "ok" if result["ok"] else "failed")
        return json.dumps(clean_output(result, 30000), ensure_ascii=False, indent=2)

    @mcp.tool()
    def open_firewall_port(
        machine: str,
        name: str,
        port: int,
        protocol: str = "TCP",
        confirm: bool = False,
    ) -> str:
        """
        Abre un puerto en el firewall de la VM (regla de entrada, requiere confirm).

        protocol se valida en runtime contra {TCP, UDP, ICMPv4, ICMPv6} (se
        usa el valor en mayúsculas validado) para no cambiar el esquema MCP.
        """
        require_confirmation(confirm, "open_firewall_port")
        validate_not_empty(machine, "machine")
        validate_not_empty(name, "name")
        protocol_value = str(protocol).upper()
        if protocol_value not in ALLOWED_FIREWALL_PROTOCOLS:
            raise ValueError(
                f"protocol inválido: {protocol!r}. "
                f"Valores: {sorted(ALLOWED_FIREWALL_PROTOCOLS)}"
            )
        try:
            port_value = int(port)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            raise ValueError(f"port inválido: {port!r}. Debe ser un entero 1-65535.") from None
        if port_value < 1 or port_value > 65535:
            raise ValueError(
                f"port fuera de rango: {port_value}. Debe estar entre 1 y 65535."
            )
        data = get_machine(machine)

        esc_name = escape_ps_single_quote(name)
        command = (
            f"New-NetFirewallRule -Name '{esc_name}' "
            f"-DisplayName '{esc_name}' "
            f"-Enabled True -Direction Inbound "
            f"-Protocol {protocol_value} -LocalPort {port_value} -Action Allow"
        )

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("open_firewall_port", machine, f"name={name} port={port_value}/{protocol_value}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def enable_firewall_rule(machine: str, name: str, confirm: bool = False) -> str:
        """Habilita una regla de firewall existente (requiere confirm)."""
        require_confirmation(confirm, "enable_firewall_rule")
        validate_not_empty(machine, "machine")
        validate_not_empty(name, "name")
        _assert_not_firewall_profile(name, "enable_firewall_rule")
        data = get_machine(machine)

        command = f"Enable-NetFirewallRule -Name '{escape_ps_single_quote(name)}'"

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("enable_firewall_rule", machine, f"enabled={name}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)

    @mcp.tool()
    def disable_firewall_rule(machine: str, name: str, confirm: bool = False) -> str:
        """Deshabilita una regla de firewall existente (requiere confirm).

        Solo reglas: nunca un perfil base (Domain/Private/Public) del
        Windows Firewall; esos se cambian con Set-NetFirewallProfile.
        """
        require_confirmation(confirm, "disable_firewall_rule")
        validate_not_empty(machine, "machine")
        validate_not_empty(name, "name")
        _assert_not_firewall_profile(name, "disable_firewall_rule")
        data = get_machine(machine)

        command = f"Disable-NetFirewallRule -Name '{escape_ps_single_quote(name)}'"

        result = run_process(
            build_ssh_args(data["ssh_host"], command),
            timeout=30,
        )

        audit_log("disable_firewall_rule", machine, f"disabled={name}")
        return json.dumps(clean_output(result), ensure_ascii=False, indent=2)