"""Every module declares its public names, defines them, and consumers take only those."""

from __future__ import annotations

import ast
import functools
import importlib
import pkgutil
import runpy
import sys
import types
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from importlib.abc import MetaPathFinder
from pathlib import Path

import pytest
import webauth_testing

import webauth
from webauth import WebAuthError
from webauth.issuer_exchange import ExchangeFailure, KeySetFetchError
from webauth.oidc import TokenEndpointError
from webauth.ports import StoreUnavailableError, UsernameTakenError

pytestmark = pytest.mark.integration

TESTS = Path(__file__).resolve().parent
REPOSITORY = TESTS.parent
SOURCE = REPOSITORY / "src"


def _modules_of(package: types.ModuleType) -> list[str]:
    return [
        package.__name__,
        *(
            module.name
            for module in pkgutil.walk_packages(package.__path__, f"{package.__name__}.")
        ),
    ]


WEBAUTH_MODULES = _modules_of(webauth)
TYPING_HOSTS = sorted((TESTS / "fixtures" / "typing_hosts").glob("*.py"))
TESTING_DISTRIBUTION = REPOSITORY / "packages" / "testing"
TESTING_MODULE_NAMES = _modules_of(webauth_testing)
SURFACE_MODULES = [*WEBAUTH_MODULES, *TESTING_MODULE_NAMES]
TESTING_MODULES = sorted((TESTING_DISTRIBUTION / "src").rglob("*.py"))
OTHER_CONSUMERS = sorted(
    path
    for path in (*TESTS.rglob("*.py"), *(TESTING_DISTRIBUTION / "tests").rglob("*.py"))
    if path not in TYPING_HOSTS
)


def _relative_id(path: Path) -> str:
    return str(path.relative_to(REPOSITORY))


def _is_webauth_module(name: str | None) -> bool:
    return name is not None and name.split(".")[0] == "webauth"


def _module_file(dotted_name: str) -> Path | None:
    candidates = [
        candidate
        for source in (SOURCE, TESTING_DISTRIBUTION / "src")
        for base in (source.joinpath(*dotted_name.split(".")),)
        for candidate in (base.with_suffix(".py"), base / "__init__.py")
    ]
    return next((file for file in candidates if file.is_file()), None)


def _bound_module(alias: ast.alias) -> tuple[str, str]:
    if alias.asname:
        return alias.asname, alias.name
    root = alias.name.split(".")[0]
    return root, root


def _imported_names(statement: ast.Import | ast.ImportFrom) -> dict[str, str]:
    if isinstance(statement, ast.Import):
        return dict(_bound_module(alias) for alias in statement.names)
    return {alias.asname or alias.name: str(statement.module) for alias in statement.names}


def _redundant_reexports(statement: ast.Import | ast.ImportFrom) -> dict[str, int]:
    if isinstance(statement, ast.Import):
        return {
            alias.asname: alias.lineno
            for alias in statement.names
            if alias.asname is not None and alias.asname == alias.name.split(".")[-1]
        }
    if statement.module is None:
        return {alias.asname or alias.name: alias.lineno for alias in statement.names}
    return {
        alias.asname: alias.lineno
        for alias in statement.names
        if alias.asname is not None and alias.asname == alias.name
    }


def _mentions_all(statement: ast.stmt) -> bool:
    return any(isinstance(node, ast.Name) and node.id == "__all__" for node in ast.walk(statement))


def _is_type_checking_guard(statement: ast.If) -> bool:
    test = statement.test
    return not statement.orelse and (
        (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING")
        or (isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING")
    )


def _literal_all_elements(statement: ast.stmt) -> list[ast.expr] | None:
    """The elements of ``__all__ = [...]`` written as one literal list, else ``None``."""
    if isinstance(statement, ast.AnnAssign):
        if isinstance(statement.target, ast.Name) and isinstance(statement.value, ast.List):
            return statement.value.elts
        return None
    if (
        isinstance(statement, ast.Assign)
        and len(statement.targets) == 1
        and isinstance(statement.targets[0], ast.Name)
        and isinstance(statement.value, ast.List)
    ):
        return statement.value.elts
    return None


def _bound_names(target: ast.expr) -> Iterator[str]:
    match target:
        case ast.Name(id=name):
            yield name
        case ast.Tuple(elts=elements) | ast.List(elts=elements):
            for element in elements:
                yield from _bound_names(element)
        case ast.Starred(value=value):
            yield from _bound_names(value)


def _defined_value_names(statement: ast.TypeAlias | ast.Assign | ast.AnnAssign) -> Iterator[str]:
    if isinstance(statement, ast.TypeAlias):
        yield statement.name.id
        return
    targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    for target in targets:
        yield from _bound_names(target)


def _record_guarded_imports(
    guard: ast.If, imported: dict[str, str], redundant: dict[str, int]
) -> list[int]:
    unreadable_lines: list[int] = []
    for inner in guard.body:
        if isinstance(inner, ast.Import | ast.ImportFrom):
            _record_import(inner, imported, redundant)
        else:
            unreadable_lines.append(inner.lineno)
    return unreadable_lines


def _record_import(
    statement: ast.Import | ast.ImportFrom, imported: dict[str, str], redundant: dict[str, int]
) -> None:
    imported.update(_imported_names(statement))
    redundant.update(_redundant_reexports(statement))


@dataclass(frozen=True)
class ModuleSurface:
    declares_all: bool
    public: dict[str, int]
    defined_callables: dict[str, int]
    defined_values: dict[str, int]
    imported_from: dict[str, str]
    redundant_reexports: dict[str, int]
    irregular_all_lines: tuple[int, ...]
    unreadable_lines: tuple[int, ...]


@functools.cache
def _surface_of(dotted_name: str) -> ModuleSurface:
    file = _module_file(dotted_name)
    assert file is not None, dotted_name
    return _surface_of_source(file.read_text())


def _surface_of_source(source: str) -> ModuleSurface:
    public: dict[str, int] = {}
    callables: dict[str, int] = {}
    values: dict[str, int] = {}
    imported: dict[str, str] = {}
    redundant: dict[str, int] = {}
    irregular_all_lines: list[int] = []
    unreadable_lines: list[int] = []
    all_declared = False
    for statement in ast.parse(source).body:
        if _mentions_all(statement):
            elements = None if all_declared else _literal_all_elements(statement)
            if elements is None:
                irregular_all_lines.append(statement.lineno)
            else:
                all_declared = True
                public = {ast.literal_eval(element): element.lineno for element in elements}
            continue
        match statement:
            case ast.FunctionDef() | ast.AsyncFunctionDef() | ast.ClassDef():
                callables[statement.name] = statement.lineno
            case ast.TypeAlias() | ast.Assign() | ast.AnnAssign():
                values.update(dict.fromkeys(_defined_value_names(statement), statement.lineno))
            case ast.Import() | ast.ImportFrom():
                _record_import(statement, imported, redundant)
            case ast.If() if _is_type_checking_guard(statement):
                unreadable_lines.extend(_record_guarded_imports(statement, imported, redundant))
            case ast.Expr():
                pass
            case _:
                unreadable_lines.append(statement.lineno)
    return ModuleSurface(
        all_declared,
        public,
        callables,
        values,
        imported,
        redundant,
        tuple(irregular_all_lines),
        tuple(unreadable_lines),
    )


def _is_private_module(dotted_name: str) -> bool:
    return any(part.startswith("_") for part in dotted_name.split("."))


def _is_defined_or_forwarded_from_own_submodule(
    dotted_name: str, name: str, surfaces: Mapping[str, ModuleSurface]
) -> bool:
    surface = surfaces[dotted_name]
    source = surface.imported_from.get(name, "")
    return (
        name in surface.defined_callables
        or name in surface.defined_values
        or (source.startswith(f"{dotted_name}.") and name in surfaces[source].public)
        or _is_the_one_public_forward_of_a_private_definition(dotted_name, name, surfaces)
    )


def _is_the_one_public_forward_of_a_private_definition(
    dotted_name: str, name: str, surfaces: Mapping[str, ModuleSurface]
) -> bool:
    source = surfaces[dotted_name].imported_from.get(name, "")
    if (
        source not in surfaces
        or not _is_private_module(source)
        or name not in surfaces[source].public
    ):
        return False
    return not any(
        other != dotted_name
        and not _is_private_module(other)
        and name in other_surface.public
        and other_surface.imported_from.get(name) == source
        for other, other_surface in surfaces.items()
    )


@functools.cache
def _surfaces_of_every_module() -> Mapping[str, ModuleSurface]:
    return {module_name: _surface_of(module_name) for module_name in SURFACE_MODULES}


@pytest.mark.parametrize("module_name", SURFACE_MODULES)
def test_every_name_a_module_lists_in_all_is_defined_there(module_name: str) -> None:
    file = _module_file(module_name)
    assert file is not None
    offences = [
        f"{_relative_id(file)}:{line}: {name}: listed in __all__ but not defined here"
        for name, line in _surface_of(module_name).public.items()
        if not _is_defined_or_forwarded_from_own_submodule(
            module_name, name, _surfaces_of_every_module()
        )
    ]

    assert offences == []


def _names_bound_outside_the_statements_the_guard_reads(
    module: types.ModuleType, surface: ModuleSurface
) -> list[str]:
    seen = {
        *surface.public,
        *surface.defined_callables,
        *surface.defined_values,
        *surface.imported_from,
    }
    hidden = [
        name
        for name, value in vars(module).items()
        if name not in seen
        and not name.startswith("_")
        and not (
            isinstance(value, types.ModuleType) and value.__name__.startswith(f"{module.__name__}.")
        )
    ]
    if "__getattr__" in vars(module):
        hidden.append("__getattr__")
    return hidden


PUBLIC_MODULES = [name for name in SURFACE_MODULES if not _is_private_module(name)]


@pytest.mark.parametrize("module_name", SURFACE_MODULES)
def test_every_module_declares_all_as_one_literal_assignment(module_name: str) -> None:
    file = _module_file(module_name)
    assert file is not None
    surface = _surface_of(module_name)
    offences = [
        f"{_relative_id(file)}:{line}: {module_name}.__all__: "
        "must be one literal assignment, never extended or built"
        for line in surface.irregular_all_lines
    ]
    if not surface.declares_all:
        offences.append(f"{_relative_id(file)}: {module_name} declares no __all__")

    assert offences == []


@pytest.mark.parametrize("module_name", SURFACE_MODULES)
def test_every_module_level_statement_is_one_the_surface_guards_can_read(
    module_name: str,
) -> None:
    file = _module_file(module_name)
    assert file is not None
    offences = [
        f"{_relative_id(file)}:{line}: a module-level statement the guard cannot read"
        for line in _surface_of(module_name).unreadable_lines
    ]

    assert offences == []


def _module_executed_from(source: str, directory: Path) -> types.ModuleType:
    file = directory / "probe.py"
    file.write_text(source)
    module = types.ModuleType("probe")
    module.__dict__.update(runpy.run_path(str(file), run_name="probe"))
    return module


@pytest.mark.parametrize("module_name", SURFACE_MODULES)
def test_a_module_binds_no_name_the_surface_guards_cannot_see(module_name: str) -> None:
    hidden = _names_bound_outside_the_statements_the_guard_reads(
        importlib.import_module(module_name), _surface_of(module_name)
    )

    assert hidden == []


@pytest.mark.parametrize(
    ("statement", "hidden"),
    [
        ("(x := 1)", ["x"]),
        ("y = (x := 1)", ["x"]),
        ("def f(a=(x := 1)): ...", ["x"]),
        ("[(x := i) for i in range(3)]", ["x"]),
        ("def __getattr__(name): ...", ["__getattr__"]),
        ("import logging\nlogging.raiseExceptions = False", []),
        ("first, *rest = [1, 2]", []),
    ],
    ids=[
        "bare walrus",
        "walrus inside an assignment",
        "walrus as a default argument",
        "walrus in a comprehension",
        "module-level __getattr__",
        "attribute assignment binds no module name",
        "unpacking targets are read",
    ],
)
def test_the_runtime_cross_check_names_what_the_syntax_reading_misses(
    statement: str, hidden: list[str], tmp_path: Path
) -> None:
    source = f"__all__ = []\n{statement}\n"

    assert (
        _names_bound_outside_the_statements_the_guard_reads(
            _module_executed_from(source, tmp_path), _surface_of_source(source)
        )
        == hidden
    )


@pytest.mark.parametrize(
    "inner",
    ["def f(): ...", "class C: ...", "X = 1", "X: int = 1"],
    ids=["function", "class", "value", "annotated value"],
)
def test_only_imports_are_readable_inside_a_type_checking_guard(inner: str) -> None:
    source = f"from typing import TYPE_CHECKING\n__all__ = []\nif TYPE_CHECKING:\n    {inner}\n"

    assert _surface_of_source(source).unreadable_lines == (4,)


@pytest.mark.parametrize(
    ("sources", "forwarded"),
    [
        (
            {
                "front": "from _leaf import Thing\n__all__ = ['Thing']\n",
                "_leaf": "class Thing: ...\n__all__ = ['Thing']\n",
            },
            True,
        ),
        (
            {
                "front": "from sibling import Thing\n__all__ = ['Thing']\n",
                "sibling": "class Thing: ...\n__all__ = ['Thing']\n",
            },
            False,
        ),
        (
            {
                "front": "from _leaf import Thing\n__all__ = ['Thing']\n",
                "second": "from _leaf import Thing\n__all__ = ['Thing']\n",
                "_leaf": "class Thing: ...\n__all__ = ['Thing']\n",
            },
            False,
        ),
    ],
    ids=[
        "a forward from a private module passes",
        "a forward from a public sibling module fails",
        "a second public forward of one private definition fails",
    ],
)
def test_the_guard_accepts_one_public_forward_of_a_private_definition(
    sources: dict[str, str], forwarded: bool
) -> None:
    surfaces = {name: _surface_of_source(source) for name, source in sources.items()}

    assert _is_defined_or_forwarded_from_own_submodule("front", "Thing", surfaces) is forwarded


def test_a_module_without_all_is_reported_as_declaring_none() -> None:
    surface = _surface_of_source("X = 1\n")

    assert (surface.declares_all, surface.irregular_all_lines) == (False, ())


@pytest.mark.parametrize("module_name", PUBLIC_MODULES)
def test_a_public_module_defines_only_underscored_names_outside_all(module_name: str) -> None:
    file = _module_file(module_name)
    assert file is not None
    surface = _surface_of(module_name)
    defined = {**surface.defined_values, **surface.defined_callables}
    offences = [
        f"{_relative_id(file)}:{line}: {module_name}.{name}: "
        "defined here but neither in __all__ nor underscored"
        for name, line in defined.items()
        if name not in surface.public and not name.startswith("_")
    ] + [
        f"{_relative_id(file)}:{line}: {module_name}.{name}: "
        "re-exported by an import that __all__ does not list"
        for name, line in surface.redundant_reexports.items()
        if name not in surface.public and not name.startswith("_")
    ]

    assert offences == []


THE_INSTALLERS_AND_STACK_CLASSES = frozenset(
    {
        "install_web_auth",
        "install_web_auth_middleware",
        "install_sign_in_routes",
        "install_resource_metadata",
        "SecurityHeadersMiddleware",
        "PathRefusalMiddleware",
        "BodySizeLimitMiddleware",
        "IpRateLimitMiddleware",
        "BearerGateMiddleware",
        "CsrfOriginMiddleware",
        "SessionGateMiddleware",
    }
)


def test_no_public_module_carries_an_installer_or_a_stack_class() -> None:
    """The composition call is the one way in: its installers and middleware classes are private."""
    carried = {
        f"{module_name}.{name}"
        for module_name in PUBLIC_MODULES
        for name in THE_INSTALLERS_AND_STACK_CLASSES
        if hasattr(importlib.import_module(module_name), name)
    }

    assert carried == set()


@dataclass(frozen=True)
class NameTaken:
    path: Path
    line: int
    module: str
    name: str


def _name_taken_by_chain(
    path: Path,
    chain: ast.Attribute,
    module_aliases: dict[str, str],
) -> list[NameTaken]:
    parts: list[str] = []
    root: ast.expr = chain
    while isinstance(root, ast.Attribute):
        parts.insert(0, root.attr)
        root = root.value
    if not isinstance(root, ast.Name) or root.id not in module_aliases:
        return []
    module = module_aliases[root.id]
    for part in parts:
        if _module_file(f"{module}.{part}") is None:
            return [NameTaken(path, chain.lineno, module, part)]
        module = f"{module}.{part}"
    return []


def _names_taken_by_import_from(
    path: Path, node: ast.ImportFrom, module_aliases: dict[str, str]
) -> list[NameTaken]:
    taken: list[NameTaken] = []
    for alias in node.names:
        dotted = f"{node.module}.{alias.name}"
        if _module_file(dotted):
            module_aliases[alias.asname or alias.name] = dotted
        else:
            taken.append(NameTaken(path, alias.lineno, str(node.module), alias.name))
    return taken


def _names_taken_from_webauth(path: Path) -> list[NameTaken]:
    module_aliases: dict[str, str] = {}
    taken: list[NameTaken] = []
    attribute_chains: list[ast.Attribute] = []
    inner_links: set[int] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.ImportFrom) and not node.level and _is_webauth_module(node.module):
            taken.extend(_names_taken_by_import_from(path, node, module_aliases))
        elif isinstance(node, ast.Import):
            for alias in (a for a in node.names if _is_webauth_module(a.name)):
                name, module = _bound_module(alias)
                module_aliases[name] = module
        elif isinstance(node, ast.Attribute):
            attribute_chains.append(node)
            inner_links.add(id(node.value))
    for chain in (c for c in attribute_chains if id(c) not in inner_links):
        taken.extend(_name_taken_by_chain(path, chain, module_aliases))
    return taken


def _rule_broken_by(taken: NameTaken, *, only_public: bool) -> str | None:
    if only_public and _is_private_module(taken.module):
        return "from a private module"
    surface = _surface_of(taken.module)
    if taken.name in surface.public or (taken.name.startswith("__") and taken.name.endswith("__")):
        return None
    if only_public:
        return "not in __all__"
    if taken.name in surface.defined_callables:
        return None
    if taken.name in surface.defined_values:
        return "a value outside __all__; pin the literal instead"
    if taken.name in surface.imported_from:
        return "only imported there; take it from where it is defined"
    return "not defined there"


def _offences_of(path: Path, *, only_public: bool) -> list[str]:
    return [
        f"{_relative_id(path)}:{taken.line}: {taken.module}.{taken.name}: {rule}"
        for taken in _names_taken_from_webauth(path)
        if (rule := _rule_broken_by(taken, only_public=only_public))
    ]


@pytest.mark.parametrize("consumer", OTHER_CONSUMERS, ids=_relative_id)
def test_a_test_takes_only_public_names_and_functions_or_classes_a_module_defines(
    consumer: Path,
) -> None:
    assert _offences_of(consumer, only_public=False) == []


@pytest.mark.parametrize("host", TYPING_HOSTS, ids=_relative_id)
def test_a_typing_host_takes_only_public_names(host: Path) -> None:
    assert _names_taken_from_webauth(host)
    assert _offences_of(host, only_public=True) == []


@pytest.mark.parametrize("module", TESTING_MODULES, ids=_relative_id)
def test_the_test_distribution_takes_only_public_names(module: Path) -> None:
    assert _offences_of(module, only_public=True) == []


@pytest.mark.parametrize(
    ("source", "refused"),
    [
        (
            "from webauth.oidc._relying_party import OidcRelyingParty",
            [("webauth.oidc._relying_party", "OidcRelyingParty", "from a private module")],
        ),
        (
            "import webauth._validation as v\nv.is_whole_number",
            [("webauth._validation", "is_whole_number", "from a private module")],
        ),
        (
            "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n"
            "    from webauth.jwt_verification import JwtVerifier",
            [("webauth.jwt_verification", "JwtVerifier", "not in __all__")],
        ),
        (
            "import webauth\nwebauth._validation.is_whole_number",
            [("webauth._validation", "is_whole_number", "from a private module")],
        ),
        ("from webauth.oidc import TokenRequest", []),
    ],
    ids=[
        "a name from a private module path",
        "a name reached through a module alias of a private module",
        "an annotation-only name outside `__all__`",
        "a private module reached through import webauth",
        "a public name",
    ],
)
def test_the_public_names_rule_refuses_a_private_name_and_a_private_module_path(
    source: str, refused: list[tuple[str, str, str]], tmp_path: Path
) -> None:
    probe = tmp_path / "probe.py"
    probe.write_text(source)

    offences = [
        (taken.module, taken.name, rule)
        for taken in _names_taken_from_webauth(probe)
        if (rule := _rule_broken_by(taken, only_public=True))
    ]

    assert offences == refused


OPTIONAL_EXTRAS = {"redis", "sqlalchemy"}
MODULES_OF_THE_EXTRAS = {"webauth.postgres"}
CORE_MODULES = [name for name in WEBAUTH_MODULES if name not in MODULES_OF_THE_EXTRAS]


def _is_webauth_or_extra_module(name: str) -> bool:
    return name.split(".")[0] in {"webauth", *OPTIONAL_EXTRAS}


class _ImportsRefusedForTheExtras(MetaPathFinder):
    """Finds no module of an optional extra, as on a host that did not install it."""

    def find_spec(
        self, fullname: str, path: Sequence[str] | None, target: types.ModuleType | None = None
    ) -> None:
        if fullname.split(".")[0] in OPTIONAL_EXTRAS:
            raise ModuleNotFoundError(f"No module named {fullname!r}", name=fullname)


@pytest.fixture
def webauth_modules_imported_afresh_without_the_extras() -> Iterator[None]:
    original = {
        name: module for name, module in sys.modules.items() if _is_webauth_or_extra_module(name)
    }
    for name in original:
        del sys.modules[name]
    refusal = _ImportsRefusedForTheExtras()
    sys.meta_path.insert(0, refusal)
    try:
        yield
    finally:
        sys.meta_path.remove(refusal)
        for name in [name for name in sys.modules if _is_webauth_or_extra_module(name)]:
            del sys.modules[name]
        sys.modules.update(original)


@pytest.mark.usefixtures("webauth_modules_imported_afresh_without_the_extras")
def test_the_core_imports_and_the_single_process_backend_counts_without_the_extras() -> None:
    """PGSTORE-08."""
    for module_name in CORE_MODULES:
        importlib.import_module(module_name)
    backend = sys.modules["webauth.rate_limit"].SingleProcessRateLimitBackend()

    assert backend.is_allowed("address", limit=1, window_seconds=60)
    assert not backend.is_allowed("address", limit=1, window_seconds=60)


@pytest.mark.usefixtures("webauth_modules_imported_afresh_without_the_extras")
def test_the_core_imports_when_the_login_module_is_imported_first() -> None:
    """PGSTORE-08."""
    for module_name in ["webauth.oidc_login", *CORE_MODULES]:
        importlib.import_module(module_name)


@pytest.mark.parametrize(
    ("error", "failure"),
    [
        pytest.param(UsernameTakenError("taken"), None, id="UsernameTakenError"),
        pytest.param(StoreUnavailableError("taken"), None, id="StoreUnavailableError"),
        pytest.param(
            KeySetFetchError("taken", ExchangeFailure.TIMED_OUT),
            ExchangeFailure.TIMED_OUT,
            id="KeySetFetchError",
        ),
        pytest.param(
            TokenEndpointError("taken", ExchangeFailure.TIMED_OUT),
            ExchangeFailure.TIMED_OUT,
            id="TokenEndpointError",
        ),
    ],
)
def test_every_public_operational_error_is_caught_as_web_auth_error_with_its_payload(
    error: Exception,
    failure: ExchangeFailure | None,
) -> None:
    with pytest.raises(WebAuthError) as caught:
        raise error

    assert str(caught.value) == "taken"
    assert getattr(caught.value, "failure", None) is failure
