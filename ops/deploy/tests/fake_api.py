"""Recorded API answers in place of `api.call`: every request a test makes must be one of them (a request not
recorded fails the test), and every request is kept, so a test can say which writes were made. No test calls an API."""

import copy
import json
from pathlib import Path

import pytest

from oy_deploy import api

RECORDED = json.loads((Path(__file__).parent / "fixtures" / "api.json").read_text())


class FakeAPI:
    def __init__(self, answers: dict):
        self.answers = copy.deepcopy(answers)
        self.calls: list[tuple[str, str, dict | None]] = []
        self.tokens: set[str] = set()

    def __call__(self, method, url, token="", body=None, form=None):
        key = f"{method} {url}"
        self.calls.append((method, url, body if form is None else form))
        self.tokens.add(token)
        if key not in self.answers:
            pytest.fail(f"an API call not recorded: {key}")
        answer = self.answers[key]
        if isinstance(answer, Exception):
            raise answer
        return copy.deepcopy(answer)

    def writes(self):
        return [(m, u, b) for m, u, b in self.calls if m != "GET"]


def install(monkeypatch, *names: str, **overrides) -> FakeAPI:
    """The recorded answers of the named sets (fixtures/api.json), later ones and `overrides` winning."""
    answers = {}
    for name in names:
        answers.update(RECORDED[name])
    answers.update(overrides)
    fake = FakeAPI(answers)
    monkeypatch.setattr(api, "call", fake)
    return fake
