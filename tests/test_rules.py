"""M2: every rule fires on its fixture and not on near misses; rule loading is strict."""

from __future__ import annotations

from datetime import timedelta

import pytest
import yaml

from helpers import NOW, load_events, rule_fixture
from homesoc.detect import detect
from homesoc.rules import RuleError, load_rules, parse_rule, queries_for, technique_url

RULE_IDS = ["HSOC-001", "HSOC-002", "HSOC-003", "HSOC-004", "HSOC-005", "HSOC-006"]


@pytest.fixture(scope="module")
def rules():
    return load_rules()


def test_six_rules_load(rules):
    assert [r.id for r in rules] == RULE_IDS
    for rule in rules:
        assert rule.technique_id.startswith("T")
        assert rule.severity in ("low", "medium", "high")
        assert rule.fingerprint
        assert rule.sources


def test_attack_mapping(rules):
    mapping = {r.id: r.technique_id for r in rules}
    assert mapping == {
        "HSOC-001": "T1543.003",
        "HSOC-002": "T1053.005",
        "HSOC-003": "T1110.001",
        "HSOC-004": "T1136.001",
        "HSOC-005": "T1070.001",
        "HSOC-006": "T1204.002",
    }
    assert technique_url("T1053.005") == "https://attack.mitre.org/techniques/T1053/005/"
    assert technique_url("T1110") == "https://attack.mitre.org/techniques/T1110/"


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_rule_fires_on_hits(rules, fixtures_dir, rule_id):
    fixture = rule_fixture(fixtures_dir, rule_id)
    assert fixture["hits"], "every rule needs at least one hit fixture"
    for scenario in fixture["hits"]:
        found = detect(rules, load_events(scenario["events"]))
        assert [d.rule.id for d in found] == [rule_id], scenario["name"]


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_rule_ignores_near_misses(rules, fixtures_dir, rule_id):
    fixture = rule_fixture(fixtures_dir, rule_id)
    assert fixture["misses"], "every rule needs at least one near-miss fixture"
    for scenario in fixture["misses"]:
        found = detect(rules, load_events(scenario["events"]))
        assert found == [], scenario["name"]


def test_burst_just_above_threshold(rules, fixtures_dir):
    events = load_events(rule_fixture(fixtures_dir, "HSOC-003")["hits"][0]["events"])
    assert len(events) == 10
    [found] = detect(rules, events)
    assert found.count == 10
    assert found.fingerprint == "admin|203.0.113.45"


def test_burst_just_below_threshold(rules, fixtures_dir):
    events = load_events(rule_fixture(fixtures_dir, "HSOC-003")["misses"][0]["events"])
    assert len(events) == 9
    assert detect(rules, events) == []


def test_burst_window_edge(rules):
    burst = next(r for r in rules if r.id == "HSOC-003")
    assert burst.threshold.count == 10
    assert burst.threshold.window == timedelta(minutes=10)


def test_fingerprint_groups_repeats(rules):
    raw = [
        {"Log": "System", "Id": 7045, "RecordId": n, "TimeCreated": f"now-{n}m", "Provider": "Service Control Manager",
         "Data": {"ServiceName": "ContosoUpdate", "ImagePath": "C:\\Program Files\\Contoso\\update.exe"}}
        for n in (1, 2, 3)
    ]
    [found] = detect(rules, load_events(raw))
    assert found.count == 3
    assert found.fingerprint == "contosoupdate|c:\\program files\\contoso\\update.exe"


def test_duplicate_events_are_deduped(rules, fixtures_dir):
    raw = rule_fixture(fixtures_dir, "HSOC-004")["hits"][0]["events"]
    [found] = detect(rules, load_events(raw + raw))
    assert found.count == 1


def test_queries_cover_every_rule_log(rules):
    queries = queries_for(rules, extra_logs=("Application",))
    assert queries["System"] == {7045, 104}
    assert queries["Security"] == {4625, 4720, 1102}
    assert queries["Microsoft-Windows-TaskScheduler/Operational"] == {106}
    assert queries["Microsoft-Windows-Windows Defender/Operational"] == {1116}
    assert queries["Application"] == set()


GOOD = {
    "id": "TEST-001",
    "title": "Test",
    "attack": {"technique": "T1000", "name": "Test", "tactic": "Test"},
    "severity": "low",
    "sources": [{"log": "System", "provider": "P", "event_ids": [1]}],
    "fingerprint": ["F"],
}


def test_parse_good_rule():
    rule = parse_rule(GOOD)
    assert rule.key_fields == ("F",)


@pytest.mark.parametrize(
    "change, message",
    [
        ({"severity": "critical"}, "severity"),
        ({"attack": {"technique": "1053", "name": "x", "tactic": "y"}}, "technique"),
        ({"sources": []}, "sources"),
        ({"sources": [{"log": "System", "event_ids": ["x"]}]}, "event_ids"),
        ({"fingerprint": []}, "fingerprint"),
        ({"threshold": {"count": 1, "window": "5m", "group_by": ["F"]}}, "count"),
        ({"threshold": {"count": 5, "window": "soon", "group_by": ["F"]}}, "window"),
        ({"id": "bad id"}, "id"),
    ],
)
def test_bad_rules_are_rejected(change, message):
    with pytest.raises(RuleError, match=message):
        parse_rule({**GOOD, **change})


def test_duplicate_rule_ids_rejected(tmp_path):
    for name in ("a.yaml", "b.yaml"):
        (tmp_path / name).write_text(yaml.safe_dump(GOOD), encoding="utf-8")
    with pytest.raises(RuleError, match="duplicate"):
        load_rules(tmp_path)


def test_match_and_exclude_patterns():
    rule = parse_rule({**GOOD, "match": {"Name": ["evil*"]}, "exclude": {"Path": ["*\\windows\\*"]}})
    events = load_events([
        {"Log": "System", "Id": 1, "RecordId": 1, "TimeCreated": "now", "Provider": "P", "Data": {"Name": "EvilTool", "Path": "D:\\tools\\x.exe", "F": "1"}},
        {"Log": "System", "Id": 1, "RecordId": 2, "TimeCreated": "now", "Provider": "P", "Data": {"Name": "EvilTool", "Path": "C:\\Windows\\x.exe", "F": "2"}},
        {"Log": "System", "Id": 1, "RecordId": 3, "TimeCreated": "now", "Provider": "P", "Data": {"Name": "GoodTool", "Path": "D:\\tools\\y.exe", "F": "3"}},
    ])
    found = detect([rule], events)
    assert [d.events[0].record_id for d in found] == [1]
