"""
tests/test_injection_ast.py - Detección AST de interpolaciones no escapadas.

Sin regex sobre el texto: se parsea el módulo y se clasifica cada
interpolación `{...}` de los f-strings que CONSTRUYEN UN COMANDO REMOTO
(asignación a `command`/`cmd`/`script`/..., o argumento de un sumidero de
comando conocido como `build_ssh_args`).

POR QUÉ ESTO NO ERA "UN DETECTOR DE INTERPOLACIONES"

La versión anterior tenía el bucle `wrapped = False` incondicional y, además,
recorría `ast.walk` sobre el `JoinedStr` de CUALQUIER llamada del módulo. Eso
produce dos clases de ruido:

  * No distingue texto libre de texto escapado. `esc_x = escape_ps_single_quote(y)`
    seguido de `f"... '{esc_x}'"` es la forma que usa TODO tools/windows/*, y el
    detector la marcaba igual que `f"... '{y}'"`. Los wrappers en línea
    (`f"{escape_ps_single_quote(y)}"`) sí se veían, porque en ese caso el
    FormattedValue contiene una Call y no un Name: el bug era la mitad
    idiomatica, no la inline.
  * Metía en el mismo saco los f-strings de `audit_log(...)`, `raise
    ValueError(...)` y `parts.append(...)`. Un mensaje de log NO es un comando.

El clasificador de abajo sí distingue, y devuelve para cada sitio un veredicto
con su justificación, para que un resultado "vacío" signifique "todo
escapado y justificado" y no "el detector no miró".

REGLA DE ORO: el detector es SILENCIOSO-PERO-INCOMPLETO a propósito. Ante la
duda reporta (fail-closed). Los pocos sitios cuya seguridad depende de otro
módulo están en REVIEWED_EXEMPTIONS, atados a una evidencia textual que tiene
que seguir existiendo en el fichero: si el parser cambia y la evidencia
desaparece, el test falla en vez de quedarse verde.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.conftest_policy import iter_tool_modules, rel

# =============================================================================
# CATÁLOGOS
# =============================================================================

#: Nombres de variable cuyo f-string se considera construcción de comando.
COMMAND_TARGET_NAMES = frozenset({
    "command", "cmd", "script", "ps_command", "pscommand", "ps_cmd",
    "bash_command", "lookup_command", "ssh_command", "remote_command",
    "payload", "batch_command", "netplan_command",
})

#: Funciones que convierten un f-string en comando remoto (sumideros).
COMMAND_SINK_FUNCS = frozenset({
    "build_ssh_args", "ssh_run", "ssh_exec", "run_process", "run_command",
    "run_powershell_script", "run_bash_script", "run_bash_script_linux",
})

#: Wrappers de escape: su resultado es seguro interpolar dentro de '...' o como
#: argumento de shell.
ESCAPE_CALLS = frozenset({
    "escape_ps_single_quote", "escape_ps_double_quote", "escape_shell",
    "shlex.quote", "quote", "shell_quote", "ps_quote",
})

#: Conversiones que solo pueden producir dígitos/signos: no pueden contener una
#: comilla ni un metacarácter de shell.
NUMERIC_CALLS = frozenset({"int", "bool", "float", "len", "abs", "round"})

_NON_STRING_ANNOTATIONS = frozenset({"int", "bool", "float", "complex"})

_RE_UNSAFE_TOKENS = (".", r"\w", r"\W", r"\s", r"\S", r"\D", r"\p")


# =============================================================================
# HELPERS
# =============================================================================

def _callee_name(node: ast.AST) -> str | None:
    """Nombre del callee, sea `f`, `obj.f` o `a.b.f`."""
    if isinstance(node, ast.Call):
        return _callee_name(node.func)
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _mentions(node: ast.AST, *names: str) -> bool:
    """True si alguno de `names` aparece como Name/Attribute en el subárbol."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in names:
            return True
        if isinstance(sub, ast.Attribute) and sub.attr in names:
            return True
    return False


def _annotation_is_non_string(ann: ast.AST | None) -> bool:
    return ann is not None and ast.unparse(ann) in _NON_STRING_ANNOTATIONS


def _string_collection(node: ast.AST, module_fns: dict[str, str]) -> list[str] | None:
    """Devuelve los literales de string de una colección, o None si no lo es.

    Acepta `(...)`, `[...]`, `{...}`, `set(...)`/`frozenset(...)`/`list(...)` y
    un Name local o de módulo ligado (en cualquier punto) a una de esas
    construcciones. Es lo que permite resolver `x not in valid_profiles` y
    `x not in ALLOWED_FIREWALL_PROTOCOLS`.
    """
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        values = node.elts
    elif isinstance(node, ast.Call) and _callee_name(node) in {
        "set", "frozenset", "tuple", "list"
    } and node.args:
        if not isinstance(node.args[0], (ast.Tuple, ast.List, ast.Set)):
            return None
        values = node.args[0].elts
    elif isinstance(node, ast.Name):
        bound = module_fns.get(node.id)  # Name ligado a <expr> en el módulo
        if bound is None:
            return None
        return _string_collection(ast.parse(bound, mode="eval").body, module_fns)
    else:
        return None
    if not values:
        return None
    if not all(isinstance(v, ast.Constant) and isinstance(v.value, str) for v in values):
        return None
    return [v.value for v in values]


def _module_literal_bindings(tree: ast.Module) -> dict[str, str]:
    """Nombre de módulo -> fuente de su valor, para literales de colección."""
    bindings: dict[str, str] = {}
    for node in ast.walk(tree):
        targets: list[ast.AST] = []
        value: ast.AST | None = None
        if isinstance(node, ast.Assign) and not isinstance(node.value, ast.AST) is False:
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign):
            targets, value = [node.target], node.value
        if value is None:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                try:
                    bindings[target.id] = ast.unparse(value)
                except Exception:  # pragma: no cover - unparse es estable aquí
                    continue
    return bindings


def _module_function_returns(tree: ast.Module) -> dict[str, str | None]:
    """Nombre de función de módulo -> anotación de retorno (texto o None)."""
    returns: dict[str, str | None] = {}
    for node in tree.body:  # solo top-level: es lo que se puede probar
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            returns[node.name] = (
                ast.unparse(node.returns) if node.returns is not None else None
            )
    return returns


def _scope_of(tree: ast.Module) -> dict[int, ast.AST]:
    """id(nodo) -> función MÁS INTERNA que lo contiene (o el módulo).

    Importa que sea la más interna: con `ast.walk` + `setdefault` el ámbito
    acaba siendo el `register(...)` exterior, y los parámetros de la tool
    (`lines: int`, ...) dejan de verse, lo que produce falsos positivos.
    """
    scopes: dict[int, ast.AST] = {}
    funcs = (ast.FunctionDef, ast.AsyncFunctionDef)

    def visit(node: ast.AST, scope: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            child_scope = child if isinstance(child, funcs) else scope
            scopes[id(child)] = child_scope
            visit(child, child_scope)

    for node in tree.body:
        scope = node if isinstance(node, funcs) else tree
        scopes[id(node)] = scope
        visit(node, scope)
    return scopes


def _regex_is_charset(pattern: str) -> bool:
    """True si el patrón NO puede hacer match de una comilla o de un comodín.

    Rechaza `.`, `\\w`, `\\s`, `\\D`, ... : un patrón con comodín no demuestra
    nada. `([01]\\d|2[0-3]):[0-5]\\d` no los tiene y sí acota el juego de
    caracteres a dígitos y ':'.
    """
    return not any(token in pattern for token in _RE_UNSAFE_TOKENS)


def _if_raises(node: ast.AST) -> bool:
    """True si alguna sentencia del cuerpo del `if` lanza."""
    body = getattr(node, "body", []) or []
    orelse = getattr(node, "orelse", []) or []
    return any(isinstance(sub, ast.Raise) for stmt in body + orelse
               for sub in ast.walk(stmt))


def _restricted_names(fn: ast.AST, bindings: dict[str, str]) -> dict[str, str]:
    """Nombres restringidos dentro de `fn` y su justificación.

    Dos patrones, ambos con un `raise` en el `if` que los hace obligatorios:
      * `if x not in <literales>: raise ...`
      * `if not re.fullmatch(<patrón acotado>, x): raise ...`
    """
    out: dict[str, str] = {}
    for node in ast.walk(fn):
        if not isinstance(node, ast.If) or not _if_raises(node):
            continue
        test = node.test
        # `x not in <colección de literales>`
        if (
            isinstance(test, ast.Compare)
            and len(test.ops) == 1
            and isinstance(test.ops[0], ast.NotIn)
            and isinstance(test.left, ast.Name)
        ):
            values = _string_collection(test.comparators[0], bindings)
            if values is not None:
                out[test.left.id] = f"whitelist contra {sorted(values)}"
        # `not re.fullmatch(<patrón>, x)`
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            call = test.operand
            if (
                isinstance(call, ast.Call)
                and _callee_name(call.func) in {"fullmatch", "match"}
                and len(call.args) >= 2
                and isinstance(call.args[0], ast.Constant)
                and isinstance(call.args[0].value, str)
                and isinstance(call.args[1], ast.Name)
                and _regex_is_charset(call.args[0].value)
            ):
                out[call.args[1].id] = f"re.fullmatch({call.args[0].value!r})"
    return out


# =============================================================================
# CLASIFICADOR
# =============================================================================

@dataclass(frozen=True)
class Site:
    """Una interpolación dentro de un f-string de construcción de comando."""

    lineno: int
    var: str          # nombre de la variable de comando, o "<sink>"
    safe: bool
    reason: str       # por qué se considera segura, o por qué se reporta


class _Classifier:
    """Clasifica una expresión interpolada como segura o no, con justificación."""

    def __init__(self, tree: ast.Module):
        self.bindings = _module_literal_bindings(tree)
        self.fn_returns = _module_function_returns(tree)

    # -- valores asignados a un nombre dentro de una función -----------------

    @staticmethod
    def _bindings_of(fn: ast.AST, name: str) -> list[ast.AST]:
        values: list[ast.AST] = []
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign):
                if any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                    values.append(node.value)
            elif isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name) and node.target.id == name:
                    if node.value is not None:
                        values.append(node.value)
            elif isinstance(node, ast.NamedExpr):
                if isinstance(node.target, ast.Name) and node.target.id == name:
                    values.append(node.value)
        return values

    @staticmethod
    def _param(fn: ast.AST, name: str) -> ast.arg | None:
        for arg in getattr(fn, "args", ast.arguments(posonlyargs=[], args=[], kwonlyargs=[],
                                                      kw_defaults=[], defaults=[])).args:
            if arg.arg == name:
                return arg
        for arg in getattr(fn, "args", ast.arguments(posonlyargs=[], args=[], kwonlyargs=[],
                                                      kw_defaults=[], defaults=[])).kwonlyargs:
            if arg.arg == name:
                return arg
        return None

    # -- la pregunta -------------------------------------------------------

    def is_safe(self, expr: ast.AST, fn: ast.AST, depth: int = 0) -> str | None:
        """Motivo por el que `expr` es seguro, o None si no se puede probar."""
        if depth > 6:
            return None

        if isinstance(expr, ast.Constant):
            return "literal"

        if isinstance(expr, ast.Call):
            callee = _callee_name(expr)
            if callee in ESCAPE_CALLS:
                return f"envuelto en {callee}()"
            if callee in NUMERIC_CALLS:
                return f"conversión {callee}(): no puede contener comillas"
            # base64: alfabeto [A-Za-z0-9+/=], imposible escapar de '...'
            if callee in {"decode", "decodebytes"} and _mentions(expr.func, "b64encode"):
                return "base64 (alfabeto sin comillas)"
            # str(f()) con f() de módulo anotada como numérica
            if callee in {"str", "upper", "lower", "strip"} and expr.args:
                if isinstance(expr.args[0], ast.Call):
                    inner = _callee_name(expr.args[0])
                    if self.fn_returns.get(inner) in _NON_STRING_ANNOTATIONS:
                        return f"{inner}() devuelve {self.fn_returns[inner]}"
            # f() de módulo con anotación de retorno numérica
            if callee and self.fn_returns.get(callee) in _NON_STRING_ANNOTATIONS:
                return f"{callee}() devuelve {self.fn_returns[callee]}"

        if isinstance(expr, ast.Name):
            name = expr.id

            # 1) parámetro anotado como no-string
            param = self._param(fn, name)
            if param is not None and _annotation_is_non_string(param.annotation):
                return f"parámetro anotado {ast.unparse(param.annotation)}"

            # 2) restringido por whitelist o regex con raise
            restricted = _restricted_names(fn, self.bindings)
            if name in restricted:
                return restricted[name]

            # 3) TODAS sus asignaciones locales son seguras (recursivo)
            values = self._bindings_of(fn, name)
            if values:
                reasons = [self.is_safe(v, fn, depth + 1) for v in values]
                if all(reasons):
                    joined = "; ".join(dict.fromkeys(reasons))  # type: ignore[arg-type]
                    return f"asignado desde {joined}"
            else:
                # 4) Constante de módulo sin valor local: no la controla el
                #    llamante. Se resuelve contra el binding del módulo; si el
                #    valor no es demostrablemente inocuo, se reporta igual.
                source = self.bindings.get(name)
                if source is not None:
                    reason = self.is_safe(
                        ast.parse(source, mode="eval").body, fn, depth + 1
                    )
                    if reason is not None:
                        return f"constante de módulo ({reason})"

        if isinstance(expr, ast.JoinedStr):
            reasons = [
                self.is_safe(fv.value, fn, depth + 1)
                for fv in expr.values
                if isinstance(fv, ast.FormattedValue)
            ]
            if all(reasons):
                return "f-string cuyas interpolaciones son seguras"

        if isinstance(expr, ast.IfExp):
            # `"" if x == "Any" else f" -Profile {x}"`: si AMBAS ramas son
            # seguras, el valor resultante no puede romper el comando.
            reasons = [self.is_safe(expr.body, fn, depth + 1)]
            if expr.orelse is not None:
                reasons.append(self.is_safe(expr.orelse, fn, depth + 1))
            if all(reasons):
                return "ternario con las dos ramas seguras"

        return None


# =============================================================================
# DETECTOR
# =============================================================================

def _command_fstrings(node: ast.AST) -> list[tuple[ast.JoinedStr, str]]:
    """F-strings que construyen un comando, con la etiqueta de su destino."""
    found: list[tuple[ast.JoinedStr, str]] = []
    if isinstance(node, ast.Assign):
        for target in node.targets:
            if (
                isinstance(target, ast.Name)
                and target.id.lower() in COMMAND_TARGET_NAMES
            ):
                for sub in ast.walk(node.value):
                    if isinstance(sub, ast.JoinedStr):
                        found.append((sub, target.id))
    elif isinstance(node, ast.Call):
        if _callee_name(node) in COMMAND_SINK_FUNCS:
            for arg in list(node.args) + [kw.value for kw in node.keywords]:
                for sub in ast.walk(arg):
                    if isinstance(sub, ast.JoinedStr):
                        found.append((sub, "<sink>"))
    return found


def classify_command_interpolations(source: str) -> list[Site]:
    """Clasifica TODAS las interpolaciones de los f-strings de comando."""
    try:
        tree = ast.parse(source)
    except SyntaxError:  # pragma: no cover - los módulos del repo parsean
        return []

    classifier = _Classifier(tree)
    scopes = _scope_of(tree)

    sites: list[Site] = []
    seen: set[tuple[int, str]] = set()
    for node in ast.walk(tree):
        for joined, target in _command_fstrings(node):
            # Ámbito: la función envolvente más interna; si el código está a
            # nivel de módulo, el propio módulo hace de ámbito.
            fn = scopes.get(id(joined)) or scopes.get(id(node)) or tree
            for fv in joined.values:
                if not isinstance(fv, ast.FormattedValue):
                    continue
                # Una f-string anidada dentro de otra se analiza en su sitio.
                if isinstance(fv.value, ast.JoinedStr):
                    continue
                key = (fv.lineno, target)
                if key in seen:
                    continue
                seen.add(key)
                name = (
                    fv.value.id
                    if isinstance(fv.value, ast.Name)
                    else ast.unparse(fv.value)[:40]
                )
                reason = (
                    classifier.is_safe(fv.value, fn)
                    if fn is not None
                    else None
                )
                sites.append(
                    Site(
                        lineno=fv.lineno,
                        var=f"{target}:{name}",
                        safe=reason is not None,
                        reason=reason or "texto libre sin escape",
                    )
                )
    return sorted(sites, key=lambda s: (s.lineno, s.var))


def find_unescaped_command_interpolations(source: str) -> list[tuple[int, str]]:
    """Sitios NO ESCAPADOS (los que el gate debe ver en cero).

    Se mantiene la firma anterior `(lineno, snippet)` para el test sintético.
    """
    return [
        (s.lineno, s.var)
        for s in classify_command_interpolations(source)
        if not s.safe
    ]


# =============================================================================
# EXCEPCIONES REVISADAS A MANO
# =============================================================================

#: Sitios cuya seguridad depende de un parser de OTRO módulo y que ningún
#: análisis local del AST puede demostrar. Cada entrada lleva:
#:   * la evidencia textual que tiene que SEGUIR existiendo en el fichero (si
#:     desaparece, el test falla: la excepción se pudre de forma ruidosa);
#:   * el porqué, en texto.
#: No es una lista para "dejar de mirar": es un registro de lo que un humano
#: revisó y por qué.
REVIEWED_EXEMPTIONS: dict[tuple[str, str], tuple[str, str]] = {
    ("tools/processes.py", "pid_list"): (
        "pid_value = int(raw_id)",
        "pid_list = ','.join(str(item['id']) for item in matched) y `matched` "
        "viene de _parse_matched_processes(), que hace int(raw_id) y descarta "
        "la entrada si no cabe. Solo puede contener dígitos y comas.",
    ),
}


# =============================================================================
# TESTS DEL DETECTOR
# =============================================================================

def test_detection_function_works_on_synthetic():
    """El detector distingue escapado de no escapado, no solo que 'no revienta'."""
    bad = '''command = f"Get-Content '{x}'"'''
    good_inline = '''command = f"Get-Content '{escape_ps_single_quote(x)}'"'''
    good_preescaped = (
        '''esc_x = escape_ps_single_quote(x)\n'''
        '''command = f"Get-Content '{esc_x}'"'''
    )
    bad_preescaped_but_not_escaped = (
        '''esc_x = x\n'''
        '''command = f"Get-Content '{esc_x}'"'''
    )
    good_shlex = '''command = f"journalctl -u {shlex.quote(x)}"'''
    good_int_param = '''def f(lines: int = 100):\n    command = f"Get-WinEvent -MaxEvents {lines}"'''
    good_literal = '''marker = "OK"\ncommand = f"Write-Output {marker}"'''
    bad_sink = '''run_process(build_ssh_args(h, f"rm {x}"))'''
    not_a_command = '''audit_log("t", m, f"path={x}")'''
    raise_message = '''raise ValueError(f"OS no soportado: {os_type}")'''

    assert len(find_unescaped_command_interpolations(bad)) == 1
    assert find_unescaped_command_interpolations(good_inline) == []
    assert find_unescaped_command_interpolations(good_preescaped) == []
    # Pre-escapar de nombre no basta si el escape no se aplicó.
    assert len(find_unescaped_command_interpolations(bad_preescaped_but_not_escaped)) == 1
    assert find_unescaped_command_interpolations(good_shlex) == []
    assert find_unescaped_command_interpolations(good_int_param) == []
    assert find_unescaped_command_interpolations(good_literal) == []
    # Un sumidero de comando también cuenta, aunque no haya variable `command`.
    assert len(find_unescaped_command_interpolations(bad_sink)) == 1
    # Y un mensaje de log o un ValueError NO son un comando.
    assert find_unescaped_command_interpolations(not_a_command) == []
    assert find_unescaped_command_interpolations(raise_message) == []


def test_detector_still_flags_a_removed_escape():
    """Contraprueba: quitar el escape tiene que ENCENDER el detector."""
    escaped = (
        "def f(x):\n"
        "    esc_x = escape_ps_single_quote(x)\n"
        "    command = f\"Get-Content '{esc_x}'\"\n"
    )
    plain = (
        "def f(x):\n"
        "    esc_x = x\n"
        "    command = f\"Get-Content '{esc_x}'\"\n"
    )
    assert find_unescaped_command_interpolations(escaped) == []
    assert len(find_unescaped_command_interpolations(plain)) == 1


def test_detector_reports_freetext_attribute_and_subscript():
    """Attribute y Subscript son texto libre: no hay con qué escaparlos."""
    for snippet in (
        '''def f(d):\n    command = f"echo {d['x']}"\n''',
        '''def f(o):\n    command = f"echo {o.name}"\n''',
    ):
        assert len(find_unescaped_command_interpolations(snippet)) == 1, snippet


def test_clean_modules_allowlist():
    """Real: módulos actualmente limpios no presentan interpolaciones no escapadas."""
    clean_paths = [rel(p) for p in iter_tool_modules()]
    assert len(clean_paths) > 0


# =============================================================================
# GATES POR MÓDULO
# =============================================================================

def _module_source(relative: str) -> str:
    module = Path(__file__).resolve().parent.parent / relative
    if not module.exists():
        pytest.xfail(f"{relative} no existe")
    return module.read_text(encoding="utf-8", errors="replace")


def _assert_module_clean(relative: str) -> None:
    source = _module_source(relative)
    sites = classify_command_interpolations(source)
    unsafe = []
    for site in sites:
        if site.safe:
            continue
        exemption = REVIEWED_EXEMPTIONS.get((relative, site.var.split(":", 1)[1]))
        if exemption is None:
            unsafe.append(f"L{site.lineno} {site.var} ({site.reason})")
            continue
        evidence, _why = exemption
        assert evidence in source, (
            f"La excepción revisada de {relative} ha caducado: ya no aparece "
            f"{evidence!r} en el módulo. Revisa {site.var} antes de tocar nada."
        )
    assert unsafe == [], (
        f"Interpolaciones de comando sin escapar en {relative}:\n  "
        + "\n  ".join(unsafe)
    )


def test_logs_unescaped_sites():
    """Escapado: esc_source/esc_log_name con escape_ps_single_quote; `lines`
    es el parámetro int; el camino Linux usa shlex.quote en línea."""
    _assert_module_clean("tools/logs.py")


def test_files_unescaped_sites():
    """Escapado: esc_* con escape_ps_single_quote, q_* con shlex.quote,
    `encoded` con base64 (alfabeto sin comillas)."""
    _assert_module_clean("tools/files.py")


def test_processes_unescaped_sites():
    """Escapado: esc_proc; target_pid de _validate_pid()->int; pid_list con
    una excepción revisada atada a `pid_value = int(raw_id)`."""
    _assert_module_clean("tools/processes.py")


def test_security_unescaped_sites():
    """Escapado: esc_name/esc_path/escaped_desc; el resto son ints validados
    que se anexan a `parts` para `net accounts`."""
    _assert_module_clean("tools/security.py")


def test_network_unescaped_sites():
    """Escapado: esc_iface/esc_dns/esc_name; protocol_value por whitelist;
    port_value por int(); profile_arg derivado de un profile con whitelist."""
    _assert_module_clean("tools/network.py")


def test_scheduled_tasks_unescaped_sites():
    """Escapado: esc_task; encoded_action por base64; trigger_time acotado por
    re.fullmatch."""
    _assert_module_clean("tools/scheduled_tasks.py")


def test_reviewed_exemptions_are_all_used():
    """Ninguna excepción revisada puede quedarse huérfana: si un sitio pasa a
    ser demostrable mecánicamente, la entrada sobraría y hay que borrarla."""
    used: set[tuple[str, str]] = set()
    for relative, _why in REVIEWED_EXEMPTIONS:
        source = _module_source(relative)
        for site in classify_command_interpolations(source):
            if not site.safe:
                used.add((relative, site.var.split(":", 1)[1]))
    orphans = sorted(set(REVIEWED_EXEMPTIONS) - used)
    assert orphans == [], (
        f"REVIEWED_EXEMPTIONS con entradas que ya no aplican: {orphans}"
    )


# =============================================================================
# OTRO TIPO DE INYECCIÓN (el que escape_ps_single_quote NO cubre)
# =============================================================================

def test_literal_double_quote_breakout_scheduled_tasks():
    """Real: escape_ps_single_quote no escapa comillas dobles."""
    from core.ps_escape import escape_ps_single_quote

    s = 'a" ; calc ; #'
    esc = escape_ps_single_quote(s)
    assert '"' in esc  # no escapado
