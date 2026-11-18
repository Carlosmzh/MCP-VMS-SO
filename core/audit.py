"""
core/audit.py - Auditoría centralizada del MCP.

Único punto de `audit_log(tool, machine, detail)` para todo el proyecto.
Sanitiza secretos antes de loguear: password_b64/password/pw/pwd/pass/token/
api_key/authorization/bearer/session/private_key/key/credential/secret nunca
llegan a logs/mcp.log ni al JSON de retorno.

El RotatingFileHandler vive en server.py (no aquí).
"""

import logging
import re
from datetime import datetime

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# REDACTOR DE SECRETOS (Fase 5)
# ---------------------------------------------------------------------------
# Dos defectos históricos corregidos aquí:
#   (a) la lista de claves era corta (no cubría pw/pwd/pass/token/api_key/...)
#   (b) el valor se capturaba como `(\S+)`, es decir SÓLO el primer token
#       separado por espacios: `secret: abc def` -> `secret: *** def` y la cola
#       del secreto se filtraba al log.
#
# Solución: dos reglas de reescritura.
#   1) Asignaciones `clave=valor` / `clave: valor` y formas de flag de
#      PowerShell/CLI (`-Password X`, `--password=X`, `/password:X`).
#   2) Para el VALOR se consume hasta el FIN DE LÍNEA (`[^\r\n]*`), de modo que
#      un secreto con espacios queda completamente eliminado. La clave se
#      conserva visible para que la auditoría siga siendo útil.
#
# Idempotente: `***` vuelve a ser `***` en una segunda pasada.

# Sufijos/prefixos tolerados (api_key, private_key, db_password, safe_mode_pw...).
_SENSITIVE_KEY = (
    r"(?:[A-Za-z0-9]+[_\-])*"          # prefijo: api_, private_, db_, ...
    r"(?:"
    r"password|passphrase|passwd|pwd|pw|pass"
    r"|secrets?|credentials?|creds?"
    r"|tokens?|api[_\-]?key|apikey|authorization|bearer|sessions?"
    r"|private[_\-]?keys?|keys?"
    r"|safe[_\-]?mode\w*"
    r")"
    r"(?:_b64)?"                       # password_b64, pw_b64, ...
)

# `(?<![A-Za-z0-9_])` impide capturar dentro de otra palabra ("monkey=" NO
# es la clave "key"; "MAXPWAGE:" NO es la clave "pw").
_SENSITIVE_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?P<key>(?:--?|/)?" + _SENSITIVE_KEY + r")"
    # `=`, `:`, `==`, `:=` con espacios opcionales, o separación por espacios
    # (forma de flag: `-Password MiClave`).
    r"(?P<sep>\s*(?::=|==|[:=])\s*|\s+)"
    # El VALOR se consume hasta el fin de línea (nunca cruza \n ni \r): así un
    # secreto con espacios queda completamente eliminado en vez de filtrar la
    # cola, y el resto del detalle en la misma línea se sacrifica a propósito.
    r"[^\r\n]*",
    re.IGNORECASE,
)

_REDACTION = "***"


def _redact_match(match: re.Match[str]) -> str:
    """Sustituye clave+separador conservando la clave y eliminando el valor."""
    return f"{match.group('key')}{match.group('sep')}{_REDACTION}"


def _redact_text(text: str) -> str:
    """Núcleo común: redacting a fin de línea. Idempotente."""
    if not text:
        return text
    # El valor se consume hasta el fin de línea (nunca cruza \n ni \r) para no
    # arrastrar el resto del detalle y para que la clave siga visible.
    return _SENSITIVE_PATTERN.sub(_redact_match, str(text))


def sanitize_detail(detail: str) -> str:
    """
    Reemplaza valores de secretos en el texto de auditoría por ***.

    Cubre asignaciones (`password=...`, `token: ...`) y flags de
    PowerShell/CLI (`-Password X`, `--password=X`, `/password:X`). El valor se
    redacta HASTA EL FIN DE LÍNEA, de forma que un secreto con espacios no
    deja cola filtrada.

    Idempotente: `sanitize_detail(sanitize_detail(x)) == sanitize_detail(x)`.

    Args:
        detail: Texto libre de detalle (resumen sin secretos idealmente).

    Returns:
        Texto con los valores sensibles redactados (o el propio `detail` si
        es vacío/None).
    """
    return _redact_text(detail)


def sanitize_text(text: str) -> str:
    """
    Redactor público para texto libre: stdout/stderr de subprocesos,
    primeras líneas de scripts, mensajes de error, etc.

    Usa exactamente el mismo motor que `sanitize_detail` (alias de contrato,
    no de implementación), de modo que un secreto se oculta igual en el log
    de auditoría que en el JSON que ve el modelo.

    Args:
        text: Texto potencialmente sensible.

    Returns:
        Texto con los valores sensibles redactados.
    """
    return _redact_text(text)


# Alias descriptivo alternativo (mismo comportamiento) para importadores que
# prefieran el nombre explícito.
redact_secrets_in_text = sanitize_text


def audit_log(tool: str, machine: str, detail: str) -> None:
    """
    Registra una acción de auditoría (secreto-sanitisada).

    Firma idéntica a la histórica de tools/*.py para refactor mecánico.

    Args:
        tool: Nombre de la herramienta.
        machine: Nombre de la máquina objetivo.
        detail: Resumen sin secretos (ou_dn, sam, share, ip nueva,
            dry_run/L2-ACK). Cualquier secreto residual se redacta.
    """
    timestamp = datetime.now().isoformat()
    logger.info(
        "AUDIT: %s | %s | %s | %s",
        timestamp,
        tool,
        machine,
        sanitize_detail(detail),
    )