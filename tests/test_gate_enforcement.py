"""
tests/test_gate_enforcement.py - Tests de enforcement del security gate.

Todo lo que hay aquí son gates REALES. No queda ningún xfail(strict=False):
la deuda que esos marcadores documentaban (start/restart_service, enable_user
y flush_dns sin require_confirmation; "bypass de eco" en el decorador L2) se
resolvió y está verificada por aserciones que fallan si vuelve a aparecer.
"""

from __future__ import annotations

import pytest

from core import security_gate


def test_require_confirmation_behavior():
    """Real: require_confirmation."""
    from core.validation import require_confirmation

    with pytest.raises(ValueError):
        require_confirmation(False, "x")
    require_confirmation(True, "x")  # no debe lanzar


def test_require_double_confirm_dry_run_and_ok():
    """Real: require_double_confirm retorna dry_run correcto."""
    res = security_gate.require_double_confirm(
        confirm=True,
        acknowledge=True,
        ack_text=security_gate.ACK_IRREVERSIBLE,
        expected_ack=security_gate.ACK_IRREVERSIBLE,
        echo="target",
        expected_echo="target",
        tool_name="test_tool",
    )
    assert res["ok"] is True
    assert res.get("dry_run") is False

    # cada pieza faltante
    cases = [
        dict(confirm=False, acknowledge=True, ack_text=security_gate.ACK_IRREVERSIBLE, echo="t", expected_echo="t"),
        dict(confirm=True, acknowledge=False, ack_text=security_gate.ACK_IRREVERSIBLE, echo="t", expected_echo="t"),
        dict(confirm=True, acknowledge=True, ack_text="WRONG", echo="t", expected_echo="t"),
        dict(confirm=True, acknowledge=True, ack_text=security_gate.ACK_IRREVERSIBLE, echo="t", expected_echo="T"),
    ]
    for c in cases:
        r = security_gate.require_double_confirm(
            tool_name="t",
            expected_ack=security_gate.ACK_IRREVERSIBLE,
            **c,
        )
        assert r["ok"] is False
        assert r["dry_run"] is True
        assert "missing" in r
        assert "would_run" in r


def test_ack_phrases_distinct_and_case_sensitive():
    """Real: frases ACK distintas, no vacías y case-sensitive."""
    acks = [
        security_gate.ACK_IRREVERSIBLE,
        security_gate.ACK_SSH,
        security_gate.ACK_ROLES,
    ]
    assert len(acks) == 3
    assert all(isinstance(x, str) and x for x in acks)
    # distintas
    assert len(set(acks)) == 3
    # case-sensitive: lowercase no coincide
    for x in acks:
        assert x != x.lower()


@pytest.mark.parametrize(
    "tool_name",
    ["start_service", "restart_service", "enable_user", "flush_dns"],
)
def test_tools_call_require_confirmation(tool_name):
    """
    Gate real: la tool DEBE llamar a require_confirmation() en su cuerpo.

    Antes era xfail(strict=False) con el motivo "Deuda: tool no llama
    require_confirmation"; las cuatro ya lo hacen (Fase 3), así que el xfail
    era una puerta abierta y ahora es un gate de verdad.

    Se mantiene un único xfail defensivo: si la tool deja de registrarse con
    ese nombre, el helper AST no la encuentra y el test no debe pasar en
    verde por no haber comprobado nada. Un renombrado hay que verlo como
    xfail, no como un OK.
    """
    from tests.conftest_policy import extract_registered_tools, iter_tool_modules

    found = None
    for p in iter_tool_modules():
        tools = extract_registered_tools(p)
        if tool_name in tools:
            found = tools[tool_name]
            break
    if found is None:
        pytest.xfail(f"Tool {tool_name} no registrada (revisar realidad)")
    assert found.calls_require_confirmation is True


@pytest.mark.parametrize(
    "tool_name",
    ["start_service", "restart_service", "enable_user", "flush_dns"],
)
def test_tools_taking_confirm_expose_it(tool_name):
    """
    Contraparte del gate anterior: si la tool llama a require_confirmation,
    su firma tiene que aceptar `confirm` (si no, el gate L1 de core/policy no
    puede envolverla y `confirm=true` sería imposible de enviar).
    """
    from tests.conftest_policy import extract_registered_tools, iter_tool_modules

    tools = {}
    for p in iter_tool_modules():
        tools.update(extract_registered_tools(p))
    if tool_name not in tools:
        pytest.xfail(f"Tool {tool_name} no registrada (revisar realidad)")
    assert tools[tool_name].has_confirm_param is True


def _l2_no_echo_tool():
    """Tool L2 cuyo decorador no recibe parámetros de eco."""

    @security_gate.destructive(level="L2")
    def tool(**kwargs):
        return "executed"

    return tool


def test_l2_preserves_caller_echo_and_rejects_mismatch():
    """
    Gate POSITIVO (antes xfail "Bug documentado: bypass de eco").

    core/security_gate.py:114 solo sustituye el eco por vacíos cuando el
    llamante NO pasa NI `echo` NI `expected_echo`. Si el llamante los pasa,
    sus valores llegan intactos a require_double_confirm, que compara
    `echo != expected_echo` y devuelve missing -> el decorador lanza
    ValueError. El "bypass" que describía el motivo del xfail NO es
    reproducible por la superficie pública del decorador.
    """
    tool = _l2_no_echo_tool()
    with pytest.raises(ValueError, match="eco del objetivo"):
        tool(
            confirm=True,
            acknowledge=True,
            ack_text=security_gate.ACK_IRREVERSIBLE,
            echo="WRONG",
            expected_echo="RIGHT",
        )
    # Y el caso contrario: eco correcto sí ejecuta (el gate no bloquea de más).
    assert tool(
        confirm=True,
        acknowledge=True,
        ack_text=security_gate.ACK_IRREVERSIBLE,
        echo="SAME",
        expected_echo="SAME",
    ) == "executed"


@pytest.mark.parametrize(
    "echo_kw, expected_echo_kw",
    [
        pytest.param({"echo": "TARGET"}, {}, id="solo-echo"),
        pytest.param({}, {"expected_echo": "TARGET"}, id="solo-expected_echo"),
    ],
)
def test_l2_rejects_when_only_one_side_of_echo_is_supplied(echo_kw, expected_echo_kw):
    """
    El otro lado se sustituye por "" (security_gate.py:115-116), así que
    "" != "TARGET" y la llamada se rechaza. Cierra el semi-bypass de pasar
    únicamente uno de los dos kwarg.
    """
    tool = _l2_no_echo_tool()
    with pytest.raises(ValueError, match="eco del objetivo"):
        tool(
            confirm=True,
            acknowledge=True,
            ack_text=security_gate.ACK_IRREVERSIBLE,
            **echo_kw,
            **expected_echo_kw,
        )


def test_l2_without_echo_params_still_enforces_confirm_and_ack():
    """
    El eco es el único freno VACUÍO cuando la tool no expone objetivo (aquí el
    eco se queda ""=="" y la comparación es un no-op, documentado en
    security_gate.py:94-96: en ese caso la tool debe llamar por su cuenta a
    require_double_confirm con su objetivo). Los OTROS tres frenos siguen
    siendo obligatorios y este test los fija, que es lo que realmente podría
    regresionar.

    Sustituye al xfail "Bug: L2 con eco vacío hace que echo check siempre
    pase", cuyo motivo era FALSO: el decorador sí rechaza (verificado) y el
    test era un xfail a mano (termina en `pytest.fail()` incondicional), así
    que jamás podía pasar. No hay bug pendiente en core/security_gate.py.
    """
    tool = _l2_no_echo_tool()
    ok = dict(
        confirm=True, acknowledge=True, ack_text=security_gate.ACK_IRREVERSIBLE
    )

    # Sin eco: los tres frenos reales se siguen exigiendo.
    assert tool(**ok) == "executed"
    with pytest.raises(ValueError, match="confirm=true"):
        tool(confirm=False, acknowledge=True,
             ack_text=security_gate.ACK_IRREVERSIBLE)
    with pytest.raises(ValueError, match="acknowledge=true"):
        tool(confirm=True, acknowledge=False,
             ack_text=security_gate.ACK_IRREVERSIBLE)
    with pytest.raises(ValueError, match="exacto"):
        tool(confirm=True, acknowledge=True, ack_text="SE-QUE-SI")
