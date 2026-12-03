"""
Dependency-light Sigma rule evaluator for offline threat hunting.

Supports the subset of the Sigma specification used by most Windows detection rules:
  * search identifiers as maps (AND of fields) or lists of maps (OR)
  * keyword lists (plain strings searched in every field value)
  * value lists (OR), null values (field absent or empty)
  * modifiers: contains, startswith, endswith, all, re (bounded), cased
  * conditions: and, or, not, parentheses, "1 of <pattern>", "all of <pattern>", "them"

Matching is case-insensitive by default, as in the Sigma specification.
This module never executes rule content: conditions are parsed by a small recursive-descent
parser, not by eval().
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

import yaml

MAX_RULE_BYTES = 256 * 1024
MAX_REGEX_LENGTH = 512
SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cased"}

Event = Mapping[str, Any]


class SigmaRuleError(ValueError):
    """Raised when a rule is malformed or uses an unsupported feature."""



def _normalize(value: Any, cased: bool) -> str:
    text = "" if value is None else str(value)
    return text if cased else text.casefold()


def _compile_field_matcher(field_spec: str, expected: Any) -> Callable[[Event], bool]:
    parts = field_spec.split("|")
    field_name, modifiers = parts[0], parts[1:]
    unknown = set(modifiers) - SUPPORTED_MODIFIERS
    if not field_name:
        raise SigmaRuleError(f"Empty field name in '{field_spec}'")
    if unknown:
        raise SigmaRuleError(f"Unsupported modifier(s) {sorted(unknown)} in '{field_spec}'")

    cased = "cased" in modifiers
    require_all = "all" in modifiers
    values = expected if isinstance(expected, list) else [expected]
    if not values:
        raise SigmaRuleError(f"Empty value list for '{field_spec}'")

    if "re" in modifiers:
        patterns = []
        for v in values:
            if not isinstance(v, str) or len(v) > MAX_REGEX_LENGTH:
                raise SigmaRuleError(f"Invalid or too long regex for '{field_spec}'")
            patterns.append(re.compile(v, 0 if cased else re.IGNORECASE))

        def match_one(actual: str, idx: int) -> bool:
            return patterns[idx].search(actual) is not None

    else:
        normalized = [None if v is None else _normalize(v, cased) for v in values]
        if "contains" in modifiers:
            op: Callable[[str, str], bool] = lambda a, e: e in a
        elif "startswith" in modifiers:
            op = lambda a, e: a.startswith(e)
        elif "endswith" in modifiers:
            op = lambda a, e: a.endswith(e)
        else:
            op = lambda a, e: a == e

        def match_one(actual: str, idx: int) -> bool:
            exp = normalized[idx]
            if exp is None:
                return actual == ""
            return op(actual, exp)

    def matcher(event: Event) -> bool:
        raw = event.get(field_name)
        actual = _normalize(raw, cased)
        results = (match_one(actual, i) for i in range(len(values)))
        return all(results) if require_all else any(results)

    return matcher


def _compile_search(identifier: str, search: Any) -> Callable[[Event], bool]:
    if isinstance(search, dict):
        if not search:
            raise SigmaRuleError(f"Search '{identifier}' is empty")
        matchers = [_compile_field_matcher(str(k), v) for k, v in search.items()]
        return lambda ev: all(m(ev) for m in matchers)

    if isinstance(search, list) and search:
        if all(isinstance(item, dict) for item in search):
            alternatives = [_compile_search(identifier, item) for item in search]
            return lambda ev: any(alt(ev) for alt in alternatives)
        if all(isinstance(item, (str, int)) for item in search):
            keywords = [str(k).casefold() for k in search]

            def keyword_matcher(ev: Event) -> bool:
                haystack = [str(v).casefold() for v in ev.values() if v is not None]
                return any(k in h for k in keywords for h in haystack)

            return keyword_matcher

    raise SigmaRuleError(f"Unsupported search definition for '{identifier}'")



_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _tokenize(condition: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    while pos < len(condition):
        m = _TOKEN_RE.match(condition, pos)
        if not m:
            if condition[pos:].strip() == "":
                break
            raise SigmaRuleError(f"Unexpected character in condition at position {pos}: '{condition}'")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


class _ConditionParser:
    """Grammar: expr := term ('or' term)* ; term := factor ('and' factor)* ;
    factor := 'not' factor | '(' expr ')' | quantifier | identifier"""

    def __init__(self, tokens: list[str], searches: dict[str, Callable[[Event], bool]]):
        self.tokens = tokens
        self.pos = 0
        self.searches = searches

    def parse(self) -> Callable[[Event], bool]:
        if not self.tokens:
            raise SigmaRuleError("Empty condition")
        node = self._expr()
        if self.pos != len(self.tokens):
            raise SigmaRuleError(f"Unexpected token '{self.tokens[self.pos]}' in condition")
        return node

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        tok = self._peek()
        if tok is None:
            raise SigmaRuleError("Condition ended unexpectedly")
        self.pos += 1
        return tok

    def _expr(self) -> Callable[[Event], bool]:
        left = self._term()
        while (self._peek() or "").lower() == "or":
            self._take()
            right = self._term()
            left = (lambda a, b: lambda ev: a(ev) or b(ev))(left, right)
        return left

    def _term(self) -> Callable[[Event], bool]:
        left = self._factor()
        while (self._peek() or "").lower() == "and":
            self._take()
            right = self._factor()
            left = (lambda a, b: lambda ev: a(ev) and b(ev))(left, right)
        return left

    def _factor(self) -> Callable[[Event], bool]:
        tok = self._take()
        low = tok.lower()
        if low == "not":
            inner = self._factor()
            return lambda ev: not inner(ev)
        if tok == "(":
            inner = self._expr()
            if self._take() != ")":
                raise SigmaRuleError("Missing closing parenthesis in condition")
            return inner
        if low in {"1", "all"} and (self._peek() or "").lower() == "of":
            self._take()
            target = self._take()
            names = list(self.searches) if target.lower() == "them" else [
                n for n in self.searches if fnmatch.fnmatchcase(n, target)
            ]
            if not names:
                raise SigmaRuleError(f"No search identifiers match '{target}'")
            funcs = [self.searches[n] for n in names]
            if low == "all":
                return lambda ev: all(f(ev) for f in funcs)
            return lambda ev: any(f(ev) for f in funcs)
        if tok in self.searches:
            return self.searches[tok]
        raise SigmaRuleError(f"Unknown identifier '{tok}' in condition")



@dataclass(frozen=True)
class SigmaRule:
    title: str
    rule_id: str
    level: str
    tags: tuple[str, ...]
    logsource: Mapping[str, str]
    path: Path
    _predicate: Callable[[Event], bool] = field(repr=False, compare=False)

    @property
    def mitre_techniques(self) -> list[str]:
        return [t.split(".", 1)[1].upper() for t in self.tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]

    def matches(self, event: Event) -> bool:
        return self._predicate(event)


def load_rule(path: Path) -> SigmaRule:
    if path.stat().st_size > MAX_RULE_BYTES:
        raise SigmaRuleError(f"{path.name}: rule file too large")
    with path.open("r", encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    if not isinstance(doc, dict):
        raise SigmaRuleError(f"{path.name}: not a yaml mapping")

    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaRuleError(f"{path.name}: missing detection/condition")

    condition = detection["condition"]
    if isinstance(condition, list):
        if len(condition) != 1:
            raise SigmaRuleError(f"{path.name}: multiple conditions are not supported")
        condition = condition[0]
    if not isinstance(condition, str):
        raise SigmaRuleError(f"{path.name}: condition must be a string")
    if "|" in condition:
        raise SigmaRuleError(f"{path.name}: aggregation conditions are not supported")

    searches = {
        str(name): _compile_search(str(name), body)
        for name, body in detection.items()
        if name not in {"condition", "timeframe"}
    }
    predicate = _ConditionParser(_tokenize(condition), searches).parse()

    return SigmaRule(
        title=str(doc.get("title", path.stem)),
        rule_id=str(doc.get("id", "")),
        level=str(doc.get("level", "medium")),
        tags=tuple(str(t).lower() for t in doc.get("tags", []) or []),
        logsource={str(k): str(v) for k, v in (doc.get("logsource") or {}).items()},
        path=path,
        _predicate=predicate,
    )


def load_rules(directory: Path) -> tuple[list[SigmaRule], list[str]]:
    rules: list[SigmaRule] = []
    errors: list[str] = []
    for path in sorted(directory.glob("*.yml")) + sorted(directory.glob("*.yaml")):
        try:
            rules.append(load_rule(path))
        except (SigmaRuleError, yaml.YAMLError, OSError) as exc:
            errors.append(f"{path.name}: {exc}")
    return rules, errors
