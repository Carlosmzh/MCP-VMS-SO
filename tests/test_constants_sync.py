"""
tests/test_constants_sync.py - Sincronización entre core/constants.py y la
realidad del código registrado.

La taxonomía de core/constants.py solo sirve si las tres listas (READONLY,
DESTRUCTIVE, IRREVERSIBLE) describen EXACTAMENTE las tools que existen. Este
módulo deriva el conjunto real de tools del AST de tools/ y lo contrasta con
las constantes, en las dos direcciones.

No queda ningún xfail(strict=False): el único que había
(`test_mutating_tools_declared_in_constants`) no documentaba deuda real, sino
un fallo estructural del propio test (comparaba contra DESTRUCTIVE |
IRREVERSIBLE olvidando READONLY_TOOLS, así que listaba como "deuda" las 71
tools de lectura que sí están declaradas). No había ni un hueco de verdad.
"""

from __future__ import annotations

from pathlib import Path

from core import constants, validation
from core.policy import LEVEL_L0, LEVEL_L1, LEVEL_L2, tool_policy
from tests.conftest_policy import extract_registered_tools, iter_tool_modules

# core/constants.py:27-32 documenta la EXCEPCIÓN deliberada al "exactamente
# una": las cuatro tools de cambio de red están en DESTRUCTIVE_TOOLS (legado,
# is_destructive()) Y en IRREVERSIBLE_TOOLS (su gate real es L2 ACK_SSH).
# tool_policy() lo resuelve con precedencia L2.
DOCUMENTED_OVERLAP = frozenset({
    "set_ip_address",
    "set_ip_address_linux",
    "set_dns_server",
    "set_dns_server_linux",
})

REPO_ROOT = Path(__file__).resolve().parent.parent


def _all_registered_tool_names() -> set[str]:
    names: set[str] = set()
    for p in iter_tool_modules():
        names.update(extract_registered_tools(p).keys())
    return names


# =============================================================================
# FORMA DE LAS CONSTANTES
# =============================================================================

def test_constants_are_frozensets():
    """Aserciones reales: constantes bien formadas e inmutables."""
    assert isinstance(constants.READONLY_TOOLS, frozenset)
    assert isinstance(constants.DESTRUCTIVE_TOOLS, frozenset)
    assert isinstance(constants.IRREVERSIBLE_TOOLS, frozenset)
    # Elementos saneados: un nombre con espacios o mayúsculas raras se
    # compararía mal contra el registro y abriría un hueco silencioso.
    for label, group in (
        ("READONLY_TOOLS", constants.READONLY_TOOLS),
        ("DESTRUCTIVE_TOOLS", constants.DESTRUCTIVE_TOOLS),
        ("IRREVERSIBLE_TOOLS", constants.IRREVERSIBLE_TOOLS),
    ):
        assert group, f"{label} no puede estar vacía"
        for name in group:
            assert name == name.strip(), f"{label}: {name!r} tiene espacios"
            assert "\n" not in name and "\t" not in name, f"{label}: {name!r}"
            assert " " not in name, f"{label}: {name!r} contiene un espacio"


# =============================================================================
# SOLAPAMIENTO DOCUMENTADO (constants.py:27-32)
# =============================================================================

def test_overlap_is_exactly_the_documented_network_tools():
    """
    Sustituye a la aserción tautológica anterior
    (`assert overlap <= DESTRUCTIVE_TOOLS`, que es cierto por construcción:
    `overlap` se define como la intersección de los dos).

    Lo que realmente importa es que el solapamiento sea el DOCUMENTADO y ni uno
    más: cualquier tool extra en ambos conjuntos está clasificada dos veces por
    una razón que nadie ha escrito, que es exactamente el agujero que la
    taxonomía dice cerrar.
    """
    overlap = constants.IRREVERSIBLE_TOOLS & constants.DESTRUCTIVE_TOOLS
    assert overlap, (
        "El solapamiento documentado (las 4 tools de cambio de red) ha "
        "desaparecido: revisa constants.py:27-32 y tool_policy()."
    )
    assert overlap == DOCUMENTED_OVERLAP, (
        "El solapamiento IRREVERSIBLE & DESTRUCTIVE no es el documentado. "
        f"Esperado={sorted(DOCUMENTED_OVERLAP)} real={sorted(overlap)}"
    )


def test_policy_resolves_the_overlap_to_l2():
    """
    La razón de que el solapamiento sea seguro: core/policy.tool_policy()
    consulta IRREVERSIBLE_TOOLS ANTES que DESTRUCTIVE_TOOLS, así que la
    clasificación más restrictiva gana. Si alguien invirtiera ese orden, las
    cuatro tools de red pasarían de exigir ACK_SSH a exigir solo confirm.
    """
    for name in DOCUMENTED_OVERLAP:
        assert tool_policy(name) == LEVEL_L2, f"{name} debe resolverse a L2"
        # Y no a L1 por accidente: ambas listas contienen el nombre.
        assert name in constants.DESTRUCTIVE_TOOLS
        assert name in constants.IRREVERSIBLE_TOOLS
        # level_names(L1) es exclusivo: una tool en ambos se cuenta solo como L2.
        assert name not in constants.DESTRUCTIVE_TOOLS - constants.IRREVERSIBLE_TOOLS


# =============================================================================
# CONSISTENCIA DE CLASIFICACIÓN
# =============================================================================

def test_readonly_is_disjoint_from_the_gated_levels():
    """
    La invariante de constants.py:23-26, verificada aquí además del
    fail-fast del import. Una tool a la vez L0 y L1/L2 está declarada
    "no exige confirm" y "exige confirm" a la vez.
    """
    conflicts = constants.READONLY_TOOLS & (
        constants.DESTRUCTIVE_TOOLS | constants.IRREVERSIBLE_TOOLS
    )
    assert conflicts == set(), f"Tools L0 y gated a la vez: {sorted(conflicts)}"


def test_every_registered_tool_is_declared_and_known():
    """
    La puerta real: TODO @mcp.tool() debe caer en una de las tres listas.
    apply_policy pone en cuarentena lo que no esté, así que una tool sin
    declarar no se ejecuta (fail-closed), pero que el conjunto no cuadre sigue
    siendo un fallo de clasificación que hay que ver.
    """
    registered = _all_registered_tool_names()
    assert registered, "el helper AST no encontró ninguna tool: el test no verificaría nada"

    declared = (
        constants.READONLY_TOOLS
        | constants.DESTRUCTIVE_TOOLS
        | constants.IRREVERSIBLE_TOOLS
    )
    missing = sorted(registered - declared)
    assert missing == [], f"Tools registradas SIN declarar en core/constants.py: {missing}"
    # `declared` es una unión, así que el solapamiento ya está colapsado: los
    # nombres contados son exactamente los registrados. (Que el solapamiento sea
    # el documentado lo comprueba test_overlap_is_exactly_the_documented_network_tools.)
    assert len(declared) == len(registered), (
        f"Hacen falta {len(registered)} tools declaradas, hay {len(declared)}"
    )


def test_no_constant_names_a_tool_that_does_not_exist():
    """
    La otra dirección, que es la que rainwater: una entrada en las constantes
    que no corresponde a ninguna tool documenta una protección inexistente. Es
    el fallo que motivó borrar `join_domain` de IRREVERSIBLE_TOOLS (no existe
    ningún @mcp.tool() con ese nombre; la real es `ad_join_domain`).
    """
    registered = _all_registered_tool_names()
    declared = (
        constants.READONLY_TOOLS
        | constants.DESTRUCTIVE_TOOLS
        | constants.IRREVERSIBLE_TOOLS
    )
    phantom = sorted(declared - registered)
    assert phantom == [], (
        f"Constantes que nombran tools inexistentes (entradas muertas): {phantom}"
    )


def test_mutating_tools_declared_in_constants():
    """
    El que era xfail(strict=False) con el motivo "Deuda: herramientas mutantes
    no declaradas". La deuda era del TEST: comparaba `registradas - (DESTRUCTIVE
    | IRREVERSIBLE)` y por eso reportaba como faltantes las 71 tools de lectura,
    que están declaradas en READONLY_TOOLS. Sumando los tres niveles el hueco
    es CERO; ahora se afirma exactamente eso, no un "vacío" accidental.

    Se mantiene la intención original (toda tool mutante está gated) pero
    vuélvese comprobable de verdad: una tool que empiece a aceptar `confirm`
    tiene que estar en DESTRUCTIVE_TOOLS o en IRREVERSIBLE_TOOLS, nunca solo
    en READONLY_TOOLS.
    """
    registered = _all_registered_tool_names()
    declared = (
        constants.READONLY_TOOLS
        | constants.DESTRUCTIVE_TOOLS
        | constants.IRREVERSIBLE_TOOLS
    )
    missing = sorted(registered - declared)
    assert missing == [], f"Faltan declarar: {missing}"

    gated = constants.DESTRUCTIVE_TOOLS | constants.IRREVERSIBLE_TOOLS
    for module in iter_tool_modules():
        for name, info in extract_registered_tools(module).items():
            if info.has_confirm_param or info.calls_require_confirmation:
                assert name in gated, (
                    f"'{name}' ({info.file}) acepta confirm o llama a "
                    "require_confirmation pero no está en DESTRUCTIVE_TOOLS ni "
                    "en IRREVERSIBLE_TOOLS: quedaría sin gate L1 en apply_policy."
                )
            else:
                assert name in constants.READONLY_TOOLS, (
                    f"'{name}' ({info.file}) no acepta confirm ni es mutante, "
                    "pero tampoco está declarado como L0. Declárala explícitamente "
                    "en vez de dejarla implícita."
                )


def test_tool_policy_rejects_undeclared_tools():
    """Deny-by-default: una tool sin clasificar no se ejecuta."""
    from core.policy import PolicyError

    for fake in ("join_domain", "tool_que_no_existe", "get_system_info_typo"):
        try:
            tool_policy(fake)
        except PolicyError:
            continue
        raise AssertionError(f"tool_policy({fake!r}) debería lanzar PolicyError")


def test_tool_policy_levels_match_the_lists():
    """Cada nombre resuelve al nivel más restrictivo que lo contiene."""
    registered = _all_registered_tool_names()
    for name in registered:
        level = tool_policy(name)
        if name in constants.IRREVERSIBLE_TOOLS:
            assert level == LEVEL_L2, name
        elif name in constants.DESTRUCTIVE_TOOLS:
            assert level == LEVEL_L1, name
        else:
            assert level == LEVEL_L0, name


# =============================================================================
# PROCEDENCIA DE DESTRUCTIVE_TOOLS
# =============================================================================

def test_is_destructive_basic():
    """Aserciones reales: is_destructive funciona."""
    assert validation.is_destructive("run_command") is True
    assert validation.is_destructive("get_system_info") is False


def test_validation_imports_from_constants():
    """
    El que estaba VACÍO: nueve líneas de comentario y un `pass`, que pasaban
    siempre. La invariante que de verdad queríamos comprobar es que
    core/validation.py no redefina DESTRUCTIVE_TOOLS, y que la que usa sea la
    MISMA constante de core/constants.py.

    Se verifica por identidad de objeto (lo fuerte: si alguien copiase el set en
    validation.py, dos objetos distintos y este test falla) y a nivel de fuente
    (la cadena de importación config -> constants).
    """
    # 1) Identidad: validation usa el objeto de constants, no una copia.
    assert validation.DESTRUCTIVE_TOOLS is constants.DESTRUCTIVE_TOOLS
    assert validation.is_destructive("run_command") is (
        "run_command" in constants.DESTRUCTIVE_TOOLS
    )

    # 2) Fuente: validation NO debe asignar el conjunto, debe importarlo.
    val_src = (REPO_ROOT / "core" / "validation.py").read_text(
        encoding="utf-8", errors="replace"
    )
    assert "from .constants import" not in val_src, (
        "validation.py debería tomar DESTRUCTIVE_TOOLS de .config, que a su vez "
        "lo reexporta desde .constants (compatibilidad Fase 0)."
    )
    assert not any(
        line.strip().startswith("DESTRUCTIVE_TOOLS")
        for line in val_src.splitlines()
    ), "validation.py no debe redefinir DESTRUCTIVE_TOOLS, solo importarlo"

    # 3) La cadena config -> constants está intacta.
    cfg_src = (REPO_ROOT / "core" / "config.py").read_text(
        encoding="utf-8", errors="replace"
    )
    assert "from .constants import" in cfg_src
    assert "DESTRUCTIVE_TOOLS" in cfg_src
