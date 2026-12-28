"""A command shows text from outside through the helper of ``_console_text``.

These checks read the source, because most messages need a fault to show up.
"""

from __future__ import annotations

import ast
import importlib
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator
from functools import cache
from pathlib import Path

import evidentia.cli
import pytest
from rich.console import Console
from rich.errors import StyleSyntaxError
from rich.markup import RE_TAGS
from rich.style import Style

MODULES = {path.stem: path.read_text(encoding="utf-8") for path in sorted(Path(evidentia.cli.__path__[0]).glob("*.py"))}
# The module of the helper writes data as it is.
COMMANDS = {name: source for name, source in MODULES.items() if name != "_console_text"}

# The calls that show a text, each with the helper for a value in it. Only the first ones read markup.
SHOWN_BY = {
    **dict.fromkeys(("print", "log", "rule", "add_row", "add_column", "Table", "Panel"), "printable"),
    **dict.fromkeys(("echo", "secho", "confirm", "BadParameter", "Markdown", "write"), "plain"),
}
# These return a number, a date or a word of the program.
HARMLESS_CALLS = {"len", "sum", "round", "int", "float", "bool", "isoformat", "fromisoformat", "strftime", "enum_value"}
# A finished document is bytes.
HARMLESS_TYPE = re.compile(r"(int|float|bool|date|datetime|bytes)( \| None)?")
# These return the text that they are given.
TEXT_CALLS = {
    *("str", "repr", "join", "format", "replace", "strip", "removeprefix", "removesuffix", "lower", "upper", "title"),
    *("split", "splitlines", "sorted", "list", "tuple", "set", "dict", "items", "keys", "values", "min", "max"),
}

Names = dict[str, list[ast.AST]]


def _name(call: ast.Call) -> str:
    return call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "")


def _helper(call: ast.Call) -> str | None:
    """Return the helper that a value in this call needs. A call that shows nothing needs none."""
    name = _name(call)
    if name == "write" and not ast.unparse(call.func).startswith("sys.std"):
        return None
    read_as_text = name in SHOWN_BY and any(keyword.arg == "markup" for keyword in call.keywords)
    return "plain" if read_as_text else SHOWN_BY.get(name)


def _functions(node: ast.AST) -> Iterator[ast.FunctionDef]:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.FunctionDef):
            yield child
        else:
            yield from _functions(child)


def _given(*trees: ast.AST) -> Names:
    """Collect everything that each name stands for, whatever the order."""
    names: Names = defaultdict(list)

    def give(target: ast.AST, value: ast.AST) -> None:
        if isinstance(target, ast.Name):
            names[target.id].append(value)
        elif isinstance(target, ast.Starred | ast.Subscript):
            give(target.value, value)
        elif isinstance(target, ast.Tuple | ast.List):
            values = [value] * len(target.elts)
            if isinstance(value, ast.Tuple | ast.List) and len(value.elts) == len(target.elts):
                values = value.elts
            counted = isinstance(value, ast.Call) and _name(value) == "enumerate"
            for item, part in list(zip(target.elts, values, strict=True))[counted:]:
                give(item, part)

    for node in (node for tree in trees for node in ast.walk(tree)):
        match node:
            case ast.Assign(targets=targets, value=value):
                for target in targets:
                    give(target, value)
            case (
                ast.For(target=target, iter=ast.Tuple(elts=values) | ast.List(elts=values))
                | ast.comprehension(target=target, iter=ast.Tuple(elts=values) | ast.List(elts=values))
            ):
                for value in values:
                    give(target, value)
            case (
                ast.AnnAssign(target=target, value=ast.expr() as value)
                | ast.AugAssign(target=target, value=value)
                | ast.NamedExpr(target=target, value=value)
                | ast.For(target=target, iter=value)
                | ast.comprehension(target=target, iter=value)
                | ast.withitem(optional_vars=ast.expr() as target, context_expr=value)
            ):
                give(target, value)
            case ast.ExceptHandler(name=str() as name) | ast.arg(arg=name):
                names[name].append(node)
            case ast.Call(func=ast.Attribute(value=place, attr="append" | "extend" | "insert" | "add"), args=values):
                for value in values:
                    give(place, value)
    return names


def _calls(source: str) -> Iterator[tuple[ast.Call, Names]]:
    """Yield every call in the functions of a module, with what the names there stand for."""
    tree = ast.parse(source)
    functions = list(_functions(tree))
    shared = _given(*(statement for statement in tree.body if isinstance(statement, ast.Assign | ast.AnnAssign)))
    shared.update({function.name: [function] for function in functions})
    for function in functions:
        names = {**shared, **_given(function)}
        for call in ast.walk(function):
            if isinstance(call, ast.Call):
                yield call, names


def _sources(node: ast.AST, helper: str, names: Names, seen: frozenset[ast.AST] = frozenset()) -> Iterator[ast.AST]:
    """Yield what a text is made of, back to where it comes from, but not what the helper has prepared.

    A name that the module does not define is one of the program.
    """
    parts: Iterable[ast.AST] = ast.iter_child_nodes(node)
    only_exceptions = False
    match node:
        case ast.Constant() | ast.ExceptHandler() | ast.arg():
            yield node
            return
        case ast.JoinedStr(values=values):
            yield node
            parts = [value for value in values if isinstance(value, ast.FormattedValue)]
        case ast.FormattedValue(format_spec=ast.JoinedStr(values=[ast.Constant(value=spec)])) if spec[-1] in "dfg%":
            return  # A number or a date.
        case ast.FormattedValue(value=value, conversion=conversion):
            parts = [value]
            only_exceptions = conversion == ord("r") and helper == "plain"
        case ast.Name(id=name):
            parts = [value for value in names.get(name, ()) if value not in seen]
            seen |= frozenset(parts)
        case ast.FunctionDef():
            parts = [part.value for part in ast.walk(node) if isinstance(part, ast.Return) and part.value]
            names = {**names, **_given(node)}
        case ast.Call(func=function, args=arguments):
            name = _name(node)
            if name in {helper, *HARMLESS_CALLS} or _helper(node):
                return  # Another call that shows a text is checked by itself.
            if name in {"repr", "dumps"} and helper == "plain":
                only_exceptions = True
            elif name == "map":
                parts = [ast.Call(arguments[0], arguments[1:], [])]
            elif isinstance(function, ast.Name) and name in names:
                parts = [function]
            elif isinstance(function, ast.Attribute) and name == "get":
                parts = [function.value, *arguments[1:]]
            elif isinstance(function, ast.Attribute) and name in TEXT_CALLS:
                parts = [function.value, *arguments]
            elif name in TEXT_CALLS:
                parts = arguments
            else:
                yield node
                return
        case ast.Attribute(attr="__name__" | "code" | "value") | ast.Compare() | ast.Lambda():
            return  # The name of a class, an error code and the value of an enum come from the program.
        case (
            ast.Attribute(value=owner, attr=field)
            | ast.Subscript(value=owner, slice=ast.Constant(value=str() as field))
        ):
            if helper == "plain" or field in _prepared_fields():
                yield node
            parts = [owner]
            only_exceptions = True
        case ast.Subscript(value=value):
            parts = [value]
        case ast.IfExp(body=body, orelse=orelse):
            parts = [body, orelse]
        case ast.ListComp(elt=element) | ast.SetComp(elt=element) | ast.GeneratorExp(elt=element):
            parts = [element]
    for part in parts:
        for source in _sources(part, helper, names, seen):
            if isinstance(source, ast.ExceptHandler) or not only_exceptions:
                yield source


@cache
def _prepared_fields() -> frozenset[str]:
    """Return the fields of a record that some command passes through the helper. Then all of them have to.

    The other fields in a call that reads markup are numbers, dates and words of the program.
    """
    return frozenset(
        field.attr if isinstance(field, ast.Attribute) else field.slice.value
        for source in COMMANDS.values()
        for call, names in _calls(source)
        if _name(call) in {"printable", "plain"}
        for field in _sources(call.args[0], "plain", names)
        if isinstance(field, ast.Attribute | ast.Subscript)
    )


def _shown(source: str) -> Iterator[tuple[ast.expr, str, Names]]:
    """Yield every value that a module shows, with its helper and what the names stand for."""
    for call, names in _calls(source):
        if helper := _helper(call):
            for value in [*call.args, *(keyword.value for keyword in call.keywords if keyword.arg != "param_hint")]:
                yield value, helper, names


def _is_raw(source: ast.AST) -> bool:
    if isinstance(source, ast.arg):
        return not (source.annotation and HARMLESS_TYPE.fullmatch(ast.unparse(source.annotation)))
    return isinstance(source, ast.ExceptHandler | ast.Call | ast.Attribute | ast.Subscript)


def _unprepared(source: str) -> list[str]:
    """Return the values that go into the output without the helper that the call needs."""
    return [
        f"line {value.lineno}: {ast.unparse(value)} needs {helper}()"
        for shown, helper, names in _shown(source)
        for value in (shown.values if isinstance(shown, ast.JoinedStr) else [shown])
        if any(map(_is_raw, _sources(value, helper, names)))
    ]


def _literal_text(node: ast.AST) -> str:
    """Return the text that the source spells out, with a letter for a value and a digit for a date or a style."""
    if isinstance(node, ast.JoinedStr):
        return "".join(map(_literal_text, node.values))
    if isinstance(node, ast.FormattedValue):
        return "0" if ast.unparse(node.value).endswith(("style", "color", ".isoformat()")) else "x"
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _is_style(tag: str) -> bool:
    if tag == "/0":
        return True
    try:
        Style.parse(tag.removeprefix("/").replace("=", " ", 1))
    except StyleSyntaxError:
        return False
    return True


def _lost_words(source: str) -> list[str]:
    """Return the words in brackets that Rich would drop, because they are no style and have no escape."""
    return [
        f"line {shown.lineno}: {tag[0]}"
        for shown, helper, names in _shown(source)
        if helper == "printable"
        for text in map(_literal_text, _sources(shown, helper, names))
        for tag in RE_TAGS.finditer(text)
        if len(tag[2]) % 2 == 0 and not _is_style(tag[3])
    ]


@pytest.mark.parametrize("module", COMMANDS)
def test_a_value_is_shown_through_the_helper(module: str) -> None:
    """A parameter, an exception or the result of a function can quote a file, a server or an option."""
    assert _unprepared(COMMANDS[module]) == []


@pytest.mark.parametrize("module", MODULES)
def test_only_the_helper_escapes_markup(module: str) -> None:
    """The function of Rich lets terminal codes and line breaks through."""
    assert "import escape" not in MODULES[module]


@pytest.mark.parametrize("module", MODULES)
def test_a_message_keeps_its_brackets(module: str) -> None:
    """Rich drops a word in brackets that is no style, so ``evidentia[gui]`` needs an escape."""
    assert _lost_words(MODULES[module]) == []


@pytest.mark.parametrize("module", MODULES)
def test_a_console_leaves_the_code_of_an_emoji_alone(module: str) -> None:
    """Rich turns ``:key:`` into a picture, also in the middle of a name, and has no escape for it."""
    values = vars(importlib.import_module(f"evidentia.cli.{module}")).values()
    shown = [value.render_str("a:key:b").plain for value in values if type(value) is Console]
    assert set(shown) <= {"a:key:b"}


# The checks themselves, with statements that stand where a command handles an exception.

COMMAND = """
HINT = "pip install evidentia[gui]"

def shorten(text: str) -> str:
    return text[:8]

def command(value: str, count: int, day: date | None) -> None:
    try:
        run()
    except ValueError as exc:
        {}
"""


@pytest.mark.parametrize(
    "statement",
    [
        "console.print(exc)",
        "console.print(f'{exc}')",
        "console.print(f'{exc!r}')",
        "console.print('Error: ' + str(exc))",
        "console.print(exc.args[0])",
        "console.print(Text.from_markup(f'{exc}'))",
        "console.print(Panel('x', title=str(exc)))",
        "console.log(f'{exc}')",
        "console.rule(f'{exc}')",
        "table.add_row('Error', str(exc))",
        "typer.echo(f'{exc}')",
        "typer.echo(f'{exc!r}')",
        "typer.secho(f'{exc}', err=True)",
        "typer.confirm(f'{exc} Continue?')",
        "sys.stderr.write(f'{exc}')",
        "raise typer.BadParameter(str(exc))",
        "reason = str(exc); console.print(f'{reason}')",
        "reasons = [exc]; console.print(*reasons)",
        "reasons = []; reasons.append(f'{exc}'); console.print(', '.join(reasons))",
        "failure = exc\n    console.print(f'{failure}')",  # after the handler
        "console.print(f'{value}')",
        "console.print(f'{value!r}')",
        "console.print(f'{value:>20}')",
        "console.print(f'{sorted(value)}')",
        "console.print(f'{shorten(value)}')",
        "console.print(f'{read(count)}')",
        "for part in value.split(): table.add_row(part)",
        "console.print(f'{record.name}')",
        "console.print(f'{row[\"title\"]}')",
        "console.print(value, markup=False)",
        "typer.echo(f'{value}')",
        "typer.echo(f'{record.rarely_shown}')",
        "typer.confirm(f'Delete {record.rarely_shown}?')",
        "Markdown(value)",
        "console.print(plain(value))",
        "typer.echo(printable(value))",
    ],
)
def test_a_value_without_its_helper_is_noticed(statement: str) -> None:
    assert _unprepared(COMMAND.format(statement)) != []


@pytest.mark.parametrize(
    "statement",
    [
        "console.print(f'{printable(exc)}')",
        "console.print(f'{printable(repr(value))}')",
        "console.print(*map(printable, value.split()))",
        "console.print(f'{plain(exc)}', markup=False)",
        "typer.echo(plain(exc))",
        "typer.echo(f'{value!r}')",
        "typer.echo(json.dumps(value))",
        "typer.confirm(f'Delete {plain(record.name)}?')",
        "raise typer.BadParameter(plain(exc), param_hint=value)",
        "reason = plain(exc); typer.echo(f'{reason}')",
        "table = Table(title=printable(value)); console.print(table)",
        "console.print(f'{count} {len(value)} {day} {exc.code} {type(exc).__name__} {rate:.0%} {day:%Y}')",
        "console.print('failed' if value == 'x' else 'done')",
        "console.print({'x': 'red'}.get(value, 'green'))",
        "for label, text in (('x', value), ('y', value)): console.print(f'{label}: {printable(text)}')",
        "console.print(HINT.removeprefix('pip'))",
        "file.write(value)",
    ],
)
def test_a_harmless_value_is_not_noticed(statement: str) -> None:
    assert _unprepared(COMMAND.format(statement)) == []


@pytest.mark.parametrize(
    "statement",
    [
        "console.print('evidentia[gui]')",
        "console.print(f'{count} evidentia[gui]')",
        "console.log('evidentia[gui]')",
        "console.print(Panel('evidentia[gui]'))",
        "table.add_row('evidentia[gui]')",
        "hint = 'evidentia[gui]'; console.print(hint)",
        "hint = 'evidentia[gui]'; console.print(f'Install {hint}')",
        "console.print(HINT)",
        "console.print(f'[dim]{HINT}[/dim]')",
        "console.print({'x': HINT}[value])",
    ],
)
def test_a_lost_word_is_noticed(statement: str) -> None:
    assert _lost_words(COMMAND.format(statement)) != []


@pytest.mark.parametrize(
    "statement",
    [
        r"console.print('evidentia\\[gui]')",
        "console.print('evidentia[gui]', markup=False)",
        "console.print(printable(HINT))",
        "console.print(f'[{color}]x[/{color}] [bold]y[/bold] [{day.isoformat()}]')",
        "typer.echo(HINT)",
    ],
)
def test_a_shown_word_is_not_noticed(statement: str) -> None:
    assert _lost_words(COMMAND.format(statement)) == []
