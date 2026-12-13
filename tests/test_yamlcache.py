"""2.22.2: yamlcache parses each distinct text once and never shares state."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "filter"))

import pytest
import yaml

import yamlcache


def setup_function():
    yamlcache.clear()


def test_same_text_is_parsed_once(monkeypatch):
    calls = []
    real = yaml.safe_load
    monkeypatch.setattr(yaml, "safe_load", lambda t: calls.append(1) or real(t))
    text = "accounts:\n  - name: a\n    user: x\n"
    assert yamlcache.safe_load(text) == {"accounts": [{"name": "a", "user": "x"}]}
    assert yamlcache.safe_load(text) == {"accounts": [{"name": "a", "user": "x"}]}
    assert len(calls) == 1


def test_changed_text_is_parsed_again():
    assert yamlcache.safe_load("a: 1\n") == {"a": 1}
    assert yamlcache.safe_load("a: 2\n") == {"a": 2}
    assert yamlcache.safe_load("a: 1\n") == {"a": 1}


def test_callers_get_independent_copies():
    first = yamlcache.safe_load("accounts:\n  - name: a\n")
    first["accounts"].append({"name": "evil"})
    first["accounts"][0]["name"] = "changed"
    assert yamlcache.safe_load("accounts:\n  - name: a\n") == {"accounts": [{"name": "a"}]}


def test_invalid_yaml_raises_and_is_not_cached():
    with pytest.raises(yaml.YAMLError):
        yamlcache.safe_load("a: [1, 2\n")
    with pytest.raises(yaml.YAMLError):
        yamlcache.safe_load("a: [1, 2\n")


def test_cache_is_bounded():
    for i in range(50):
        yamlcache.safe_load(f"n: {i}\n")
    assert len(yamlcache._CACHE) <= yamlcache._MAX
