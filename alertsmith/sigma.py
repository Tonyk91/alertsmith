"""A Sigma rule engine.

Detections live in `detections/*.yml` as ordinary Sigma, not in Python. That is
the point: rules are content, reviewed and changed by whoever owns the detection,
without touching the service that runs them. It also means the rules survive this
project — Sigma converts to Splunk, Sentinel, Elastic and Chronicle.

Supported subset of the specification:

  logsource      product / service / category
  detection      selection maps, lists of maps, keyword lists
  modifiers      contains, startswith, endswith, re, cidr, all, gt, gte, lt, lte
  values         wildcards (* and ?), null, numeric, case-insensitive by default
  condition      and / or / not, parentheses, `N of pattern*`, `all of them`

Not supported, and deliberately: base64offset, utf16 and the encoding modifiers.
They matter for endpoint content this corpus does not contain, and a half-working
decoder in a detection engine is worse than an absent one — it produces rules that
look like they fire and do not.
"""

from __future__ import annotations

import fnmatch
from functools import lru_cache
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

from .events import LogEvent
from .models import Severity

try:
    import yaml
except ImportError as exc:  # pragma: no cover - dependency is declared
    raise ImportError("alertsmith.sigma requires pyyaml (pip install -e '.[dev]')") from exc


class SigmaError(ValueError):
    pass


LEVEL_TO_SEVERITY = {
    "informational": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


# --------------------------------------------------------------------------
# value matching
# --------------------------------------------------------------------------

def _as_text(value: Any) -> str:
    return "" if value is None else str(value)


@lru_cache(maxsize=4096)
def _compile_pattern(pattern: str) -> re.Pattern[str]:
    r"""Translate a Sigma value into a regex, honouring the escape rules.

    Walked character by character rather than handed to `fnmatch`, because the
    escapes and the Windows path separator are the same character and any
    search-and-replace approach gets `C:\\Users\\*` wrong: the naive version
    replaced the `\*` sitting inside `\\*` and produced a pattern demanding a
    literal asterisk, which matched nothing and said nothing.

        \*  \?   escaped wildcard, matches the literal character
        \\       literal backslash
        \x       literal backslash followed by x (Sigma allows the lone form)
        *  ?     wildcard
    """
    out: list[str] = []
    i, n = 0, len(pattern)
    while i < n:
        char = pattern[i]
        if char == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if nxt in ("*", "?", "\\"):
                out.append(re.escape(nxt))
                i += 2
                continue
            out.append(re.escape("\\"))
            i += 1
            continue
        if char == "*":
            out.append(".*")
        elif char == "?":
            out.append(".")
        else:
            out.append(re.escape(char))
        i += 1
    return re.compile(f"(?s:{''.join(out)})\\Z", re.IGNORECASE)


def _wildcard_match(pattern: str, value: str) -> bool:
    """Sigma wildcards are * and ?, matched case-insensitively."""
    return _compile_pattern(pattern).match(value) is not None


def _compare_numeric(op: str, actual: Any, expected: Any) -> bool:
    try:
        a, b = float(actual), float(expected)
    except (TypeError, ValueError):
        return False
    return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op]


def _match_scalar(actual: Any, expected: Any, modifiers: list[str]) -> bool:
    if expected is None:
        return actual is None or actual == ""
    if actual is None:
        return False

    for op in ("gt", "gte", "lt", "lte"):
        if op in modifiers:
            return _compare_numeric(op, actual, expected)

    if "cidr" in modifiers:
        try:
            return ipaddress.ip_address(_as_text(actual)) in ipaddress.ip_network(
                _as_text(expected), strict=False)
        except ValueError:
            return False

    if "re" in modifiers:
        return re.search(_as_text(expected), _as_text(actual), re.IGNORECASE) is not None

    text = _as_text(actual)
    want = _as_text(expected)

    if "contains" in modifiers:
        return _wildcard_match(f"*{want}*", text)
    if "startswith" in modifiers:
        return _wildcard_match(f"{want}*", text)
    if "endswith" in modifiers:
        return _wildcard_match(f"*{want}", text)

    if isinstance(expected, (int, float)) and not isinstance(expected, bool):
        try:
            return float(actual) == float(expected)
        except (TypeError, ValueError):
            return False
    return _wildcard_match(want, text)


def _match_field(event: LogEvent, key: str, expected: Any) -> bool:
    name, *modifiers = key.split("|")
    values = expected if isinstance(expected, list) else [expected]
    actual = event.get(name)

    # `|all` flips the list from any-of to all-of.
    combine = all if "all" in modifiers else any
    return combine(_match_scalar(actual, v, modifiers) for v in values)


def _match_keywords(event: LogEvent, keywords: list[Any]) -> bool:
    """A bare list with no field names searches every normalised value."""
    haystack = " ".join(_as_text(v) for v in event.fields.values())
    return any(_wildcard_match(f"*{_as_text(k)}*", haystack) for k in keywords)


def _match_selection(event: LogEvent, selection: Any) -> bool:
    if isinstance(selection, list):
        # A list of maps is OR; a list of scalars is a keyword search.
        if all(isinstance(item, dict) for item in selection):
            return any(_match_selection(event, item) for item in selection)
        return _match_keywords(event, selection)
    if isinstance(selection, dict):
        return all(_match_field(event, k, v) for k, v in selection.items())
    raise SigmaError(f"unsupported selection type: {type(selection).__name__}")


# --------------------------------------------------------------------------
# condition expressions
# --------------------------------------------------------------------------

_TOKEN = re.compile(r"\(|\)|\b(?:and|or|not|of|them|all)\b|[A-Za-z0-9_*]+")


def _tokenize(condition: str) -> list[str]:
    tokens = _TOKEN.findall(condition)
    if not tokens:
        raise SigmaError(f"empty or unparsable condition: {condition!r}")
    return tokens


class _ConditionParser:
    """Recursive descent over the Sigma condition grammar."""

    def __init__(self, tokens: list[str], results: dict[str, bool]):
        self.tokens = tokens
        self.pos = 0
        self.results = results

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise SigmaError("unexpected end of condition")
        self.pos += 1
        return token

    def parse(self) -> bool:
        value = self.parse_or()
        if self.peek() is not None:
            raise SigmaError(f"trailing tokens in condition at {self.peek()!r}")
        return value

    def parse_or(self) -> bool:
        value = self.parse_and()
        while self.peek() == "or":
            self.take()
            value = self.parse_and() or value
        return value

    def parse_and(self) -> bool:
        value = self.parse_not()
        while self.peek() == "and":
            self.take()
            value = self.parse_not() and value
        return value

    def parse_not(self) -> bool:
        if self.peek() == "not":
            self.take()
            return not self.parse_not()
        return self.parse_primary()

    def parse_primary(self) -> bool:
        token = self.take()
        if token == "(":
            value = self.parse_or()
            if self.take() != ")":
                raise SigmaError("unbalanced parenthesis in condition")
            return value
        if token == "all" and self.peek() == "of":
            self.take()
            return self._quantify(self.take(), require_all=True)
        if token.isdigit() and self.peek() == "of":
            self.take()
            return self._quantify(self.take(), minimum=int(token))
        if token in self.results:
            return self.results[token]
        raise SigmaError(f"unknown search identifier in condition: {token!r}")

    def _quantify(self, pattern: str, *, require_all: bool = False, minimum: int = 1) -> bool:
        names = (list(self.results) if pattern == "them"
                 else [n for n in self.results if fnmatch.fnmatchcase(n, pattern)])
        if not names:
            raise SigmaError(f"quantifier matched no search identifiers: {pattern!r}")
        hits = sum(1 for n in names if self.results[n])
        return hits == len(names) if require_all else hits >= minimum


# --------------------------------------------------------------------------
# rules
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class SigmaRule:
    id: str
    title: str
    level: str
    logsource: dict[str, str]
    detection: dict[str, Any]
    condition: str
    description: str = ""
    tags: tuple[str, ...] = ()
    falsepositives: tuple[str, ...] = ()
    fields: tuple[str, ...] = ()
    path: str = ""

    @property
    def severity(self) -> Severity:
        return LEVEL_TO_SEVERITY.get(self.level.lower(), Severity.MEDIUM)

    def matches_logsource(self, event: LogEvent) -> bool:
        service = self.logsource.get("service")
        category = self.logsource.get("category")
        if service and service != event.source.value:
            return False
        if category and category != event.category:
            return False
        return True

    def matches(self, event: LogEvent) -> bool:
        if not self.matches_logsource(event):
            return False
        results = {name: _match_selection(event, sel) for name, sel in self.detection.items()}
        return _ConditionParser(_tokenize(self.condition), results).parse()


def load_rule(path: str | Path) -> SigmaRule:
    path = Path(path)
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise SigmaError(f"{path}: rule must be a YAML mapping")

    for required in ("title", "logsource", "detection"):
        if required not in doc:
            raise SigmaError(f"{path}: missing required key {required!r}")

    detection = dict(doc["detection"])
    condition = detection.pop("condition", None)
    if condition is None:
        raise SigmaError(f"{path}: detection block has no condition")
    if not detection:
        raise SigmaError(f"{path}: detection block has no search identifiers")

    def tup(key: str) -> tuple[str, ...]:
        value = doc.get(key) or []
        return tuple(str(v) for v in (value if isinstance(value, list) else [value]))

    return SigmaRule(
        id=str(doc.get("id", path.stem)),
        title=str(doc["title"]),
        level=str(doc.get("level", "medium")),
        logsource={k: str(v) for k, v in (doc.get("logsource") or {}).items()},
        detection=detection,
        condition=str(condition),
        description=str(doc.get("description", "")),
        tags=tup("tags"),
        falsepositives=tup("falsepositives"),
        fields=tup("fields"),
        path=str(path),
    )


_AMBIGUOUS_ESCAPE = re.compile(r"\\[*?]")


def lint_rule(rule: SigmaRule) -> list[str]:
    r"""Find rules that will silently never fire.

    The one that matters: in Sigma, ``\*`` is an *escaped literal asterisk*, not a
    path separator followed by a wildcard. So a Windows path written the obvious
    way —

        process.executable: 'C:\Users\*\Downloads\*'

    — asks for a literal asterisk in the path and matches nothing, forever, with
    no error anywhere. Write ``C:\\Users\\*\\Downloads\\*`` to mean separator then
    wildcard, or key on a forward-slash field.

    A detection that never fires is worse than a missing one: the missing rule is
    visible on a coverage review and the dead rule looks like coverage.
    """
    problems: list[str] = []
    for name, selection in rule.detection.items():
        for field_name, value in _iter_values(selection):
            for text in (v for v in value if isinstance(v, str)):
                if _AMBIGUOUS_ESCAPE.search(text):
                    problems.append(
                        f"{rule.id}: {name}.{field_name} contains an escaped wildcard "
                        f"({text!r}). In Sigma this matches a literal '*' or '?'. If a "
                        f"Windows path separator was meant, double the backslash.")
    return problems


def _iter_values(selection: Any) -> Iterator[tuple[str, list[Any]]]:
    if isinstance(selection, dict):
        for key, value in selection.items():
            yield key, value if isinstance(value, list) else [value]
    elif isinstance(selection, list):
        for item in selection:
            if isinstance(item, dict):
                yield from _iter_values(item)
            else:
                yield "keywords", [item]


def load_ruleset(directory: str | Path, *, strict: bool = True) -> list[SigmaRule]:
    directory = Path(directory)
    rules = [load_rule(p) for p in sorted(directory.glob("*.yml"))]

    ids = [r.id for r in rules]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        raise SigmaError(f"duplicate rule ids in {directory}: {sorted(duplicates)}")

    if strict:
        problems = [p for r in rules for p in lint_rule(r)]
        if problems:
            raise SigmaError("ruleset lint failed:\n  " + "\n  ".join(problems))
    return rules


@dataclass
class Detection:
    rule: SigmaRule
    event: LogEvent

    def to_dict(self) -> dict[str, Any]:
        return {"rule_id": self.rule.id, "rule": self.rule.title,
                "level": self.rule.level, "event_id": self.event.id}


class RuleEngine:
    """Evaluates a ruleset over events."""

    def __init__(self, rules: Iterable[SigmaRule]):
        self.rules = list(rules)

    @classmethod
    def from_directory(cls, directory: str | Path) -> "RuleEngine":
        return cls(load_ruleset(directory))

    def match(self, event: LogEvent) -> list[SigmaRule]:
        return [r for r in self.rules if r.matches(event)]

    def run(self, events: Iterable[LogEvent]) -> Iterator[Detection]:
        for event in events:
            for rule in self.match(event):
                yield Detection(rule=rule, event=event)
