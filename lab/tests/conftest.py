import pytest

from iamlogic import Analyzer


@pytest.fixture
def az():
    return Analyzer()
