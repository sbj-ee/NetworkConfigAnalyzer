from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def iosxr_text() -> str:
    return (FIXTURES / "sample_iosxr.txt").read_text(encoding="utf-8")


@pytest.fixture
def nxos_text() -> str:
    return (FIXTURES / "sample_nxos.txt").read_text(encoding="utf-8")


@pytest.fixture
def iosxr_path() -> Path:
    return FIXTURES / "sample_iosxr.txt"


@pytest.fixture
def nxos_path() -> Path:
    return FIXTURES / "sample_nxos.txt"
