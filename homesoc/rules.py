"""Detection rules: YAML files in rules/, each mapped to a MITRE ATT&CK technique."""

from __future__ import annotations

import dataclasses
import fnmatch
import re
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from homesoc import paths
from homesoc.events import Event
from homesoc.timeutil import parse_duration

SEVERITIES = ("low", "medium", "high")
_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
_RULE_ID = re.compile(r"^[A-Z]+-\d{3}$")


class RuleError(ValueError):
    """A rule file is missing something or has a bad value."""


@dataclass(frozen=True)
class Source:
    log: str
    provider: str
    event_ids: tuple[int, ...]

    def accepts(self, event: Event) -> bool:
        if event.log.lower() != self.log.lower():
            return False
        if self.provider and event.provider.lower() != self.provider.lower():
            return False
        return event.event_id in self.event_ids


@dataclass(frozen=True)
class Threshold:
    count: int
    window: timedelta
    group_by: tuple[str, ...]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    description: str
    technique_id: str
    technique_name: str
    tactic: str
    severity: str
    sources: tuple[Source, ...]
    fingerprint: tuple[str, ...]
    key_fields: tuple[str, ...]
    match: dict[str, tuple[str, ...]] = field(default_factory=dict, hash=False, compare=False)
    exclude: dict[str, tuple[str, ...]] = field(default_factory=dict, hash=False, compare=False)
    threshold: Threshold | None = None
    path: str = ""

    @property
    def logs(self) -> tuple[str, ...]:
        seen: dict[str, None] = {}
        for source in self.sources:
            seen.setdefault(source.log, None)
        return tuple(seen)

    @property
    def technique_url(self) -> str:
        return technique_url(self.technique_id)

    def applies_to(self, event: Event) -> bool:
        if not any(source.accepts(event) for source in self.sources):
            return False
        for name, patterns in self.match.items():
            if not _matches_any(event.get(name), patterns):
                return False
        for name, patterns in self.exclude.items():
            if _matches_any(event.get(name), patterns):
                return False
        return True

    def fingerprint_of(self, event: Event) -> str:
        return "|".join(event.get(name).strip().lower() for name in self.fingerprint)

    def group_key(self, event: Event) -> str:
        fields = self.threshold.group_by if self.threshold else self.fingerprint
        return "|".join(event.get(name).strip().lower() for name in fields)

    def key_values(self, event: Event) -> dict[str, str]:
        return {name: event.get(name) for name in self.key_fields if event.get(name)}


def technique_url(technique_id: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"


def _matches_any(value: str, patterns: tuple[str, ...]) -> bool:
    value = value.lower()
    return any(fnmatch.fnmatchcase(value, pattern.lower()) for pattern in patterns)


def _require(doc: dict, key: str, where: str) -> Any:
    if key not in doc or doc[key] in (None, "", []):
        raise RuleError(f"{where}: missing '{key}'")
    return doc[key]


def _str_tuple(value: Any, where: str, key: str) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(v, (str, int)) for v in value):
        raise RuleError(f"{where}: '{key}' must be a list of strings")
    return tuple(str(v) for v in value)


def _field_map(value: Any, where: str, key: str) -> dict[str, tuple[str, ...]]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise RuleError(f"{where}: '{key}' must map field names to values")
    return {str(name): _str_tuple(patterns, where, f"{key}.{name}") for name, patterns in value.items()}


def parse_rule(doc: Any, where: str = "rule") -> Rule:
    if not isinstance(doc, dict):
        raise RuleError(f"{where}: a rule file must be a YAML mapping")
    rule_id = str(_require(doc, "id", where))
    if not _RULE_ID.match(rule_id):
        raise RuleError(f"{where}: id '{rule_id}' should look like HSOC-001")
    where = f"{where} ({rule_id})"
    attack = _require(doc, "attack", where)
    if not isinstance(attack, dict):
        raise RuleError(f"{where}: 'attack' must have technique, name and tactic")
    technique = str(_require(attack, "technique", where))
    if not _TECHNIQUE.match(technique):
        raise RuleError(f"{where}: ATT&CK technique '{technique}' should look like T1053 or T1053.005")
    severity = str(_require(doc, "severity", where)).lower()
    if severity not in SEVERITIES:
        raise RuleError(f"{where}: severity must be one of {', '.join(SEVERITIES)}")

    raw_sources = _require(doc, "sources", where)
    if not isinstance(raw_sources, list):
        raise RuleError(f"{where}: 'sources' must be a list")
    sources = []
    for index, raw in enumerate(raw_sources):
        here = f"{where} source {index + 1}"
        if not isinstance(raw, dict):
            raise RuleError(f"{here}: must have log, provider and event_ids")
        ids = _require(raw, "event_ids", here)
        if isinstance(ids, int):
            ids = [ids]
        if not isinstance(ids, list) or not all(isinstance(i, int) for i in ids):
            raise RuleError(f"{here}: event_ids must be a list of numbers")
        sources.append(Source(log=str(_require(raw, "log", here)), provider=str(raw.get("provider") or ""), event_ids=tuple(ids)))

    fingerprint = _str_tuple(_require(doc, "fingerprint", where), where, "fingerprint")
    key_fields = _str_tuple(doc.get("key_fields") or list(fingerprint), where, "key_fields")

    threshold = None
    if doc.get("threshold") is not None:
        raw_t = doc["threshold"]
        if not isinstance(raw_t, dict):
            raise RuleError(f"{where}: threshold needs count, window and group_by")
        count = _require(raw_t, "count", where)
        if not isinstance(count, int) or count < 2:
            raise RuleError(f"{where}: threshold count must be a whole number of at least 2")
        try:
            window = parse_duration(_require(raw_t, "window", where))
        except ValueError as exc:
            raise RuleError(f"{where}: threshold window: {exc}") from None
        group_by = _str_tuple(_require(raw_t, "group_by", where), where, "threshold.group_by")
        threshold = Threshold(count=count, window=window, group_by=group_by)

    return Rule(
        id=rule_id,
        title=str(_require(doc, "title", where)),
        description=" ".join(str(doc.get("description") or "").split()),
        technique_id=technique,
        technique_name=str(_require(attack, "name", where)),
        tactic=str(_require(attack, "tactic", where)),
        severity=severity,
        sources=tuple(sources),
        fingerprint=fingerprint,
        key_fields=key_fields,
        match=_field_map(doc.get("match"), where, "match"),
        exclude=_field_map(doc.get("exclude"), where, "exclude"),
        threshold=threshold,
    )


def load_rules(directory: Path | None = None) -> list[Rule]:
    directory = directory or paths.rules_dir()
    files = sorted(directory.glob("*.yaml")) + sorted(directory.glob("*.yml"))
    if not files:
        raise RuleError(f"No rule files found in {paths.display_path(directory)}")
    rules: list[Rule] = []
    seen: set[str] = set()
    for file in files:
        try:
            doc = yaml.safe_load(file.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise RuleError(f"{file.name}: not valid YAML: {exc}") from None
        rule = parse_rule(doc, where=file.name)
        if rule.id in seen:
            raise RuleError(f"{file.name}: duplicate rule id {rule.id}")
        seen.add(rule.id)
        rules.append(dataclasses.replace(rule, path=file.name))
    return sorted(rules, key=lambda r: r.id)


def queries_for(rules: list[Rule], extra_logs: tuple[str, ...] = ()) -> dict[str, set[int]]:
    """Which event IDs to ask for, per log. Extra logs are status-checked only."""
    queries: dict[str, set[int]] = {}
    for rule in rules:
        for source in rule.sources:
            queries.setdefault(source.log, set()).update(source.event_ids)
    for log in extra_logs:
        queries.setdefault(log, set())
    return queries
