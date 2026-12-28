"""tests/conftest.py
------------------
Pytest configuration and output formatting hooks.
"""

from __future__ import annotations

import sys
from typing import Any
from unittest.mock import Mock

from chromadb import EmbeddingFunction
import pytest

class DummyEmbeddingFunction(EmbeddingFunction):
    """Fast dummy embedding function for isolated unit tests without neural model overhead."""

    def __init__(self, vectors: dict[str, list[float]] | None = None) -> None:
        self.vectors = vectors or {}

    def __call__(self, input: list[str]) -> list[list[float]]:
        return [self.vectors.get(text, [0.0] * 384) for text in input]

    @staticmethod
    def name() -> str:
        return "dummy_embedding_function"

    def get_config(self) -> dict[str, Any]:
        return {}

    @staticmethod
    def build_from_config(config: dict[str, Any]) -> "DummyEmbeddingFunction":
        return DummyEmbeddingFunction()


@pytest.fixture
def dummy_embedding_fn() -> DummyEmbeddingFunction:
    return DummyEmbeddingFunction()


@pytest.fixture
def embedding_factory() -> type[DummyEmbeddingFunction]:
    return DummyEmbeddingFunction


@pytest.fixture
def offline_embedding_factory(monkeypatch, dummy_embedding_fn):
    """Keep the real ChromaDB collection and replace only model initialization."""
    factory = Mock(return_value=dummy_embedding_fn)
    monkeypatch.setattr("src.memory.experience_store.embedding_functions.SentenceTransformerEmbeddingFunction", factory)
    return factory


ASSERTION_MESSAGES = {
    "test_gateway_protection": "[ASSERTION OK] Target 172.28.0.1 (GATEWAY) flagged as immutable: can_block_ip == False",
    "test_client_protection": "[ASSERTION OK] Target 172.28.0.10 (CLIENT) flagged as immutable: can_block_ip == False",
    "test_server_protection": "[ASSERTION OK] Target 172.28.0.20 (SERVER) flagged as immutable: can_block_ip == False",
    "test_mac_based_rejection": "[ASSERTION OK] Protected MACs (02:42:ac:1c:00:0a, 02:42:ac:1c:00:14, 02:42:ac:1c:00:01) rejected even if IP spoofed",
    "test_attacker_blockable": "[ASSERTION OK] 172.28.0.66 (UNTRUSTED) can_block_ip == True, block allowed",
    "test_blast_radius_attacker": '[ASSERTION OK] calculate_blast_radius("172.28.0.66") == {"172.28.0.20"}',
    "test_blast_radius_client": '[ASSERTION OK] calculate_blast_radius("172.28.0.10") == {"172.28.0.20"}',
    "test_symbolic_predicate": "[EVAL] Alert with delta_seq=50 rejected rule requiring delta_seq > 1460: V(x, Rk) == False\n[EVAL] Alert with delta_arp=1 accepted rule requiring delta_arp == 1: V(x, Rk) == True",
}


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "integration: requires a configured Docker lab or cached embedding model")


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_logreport(report: pytest.TestReport):
    yield
    if report.when == "call" and report.passed:
        test_name = report.nodeid.split("::")[-1]
        msg = ASSERTION_MESSAGES.get(test_name)
        if msg:
            sys.__stdout__.write(f"\n{msg}\n")
            sys.__stdout__.flush()
