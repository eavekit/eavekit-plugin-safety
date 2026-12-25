import base64

import pytest
from eavekit import testing

from eavekit_safety import Safety

KEY = base64.b64encode(b"k" * 32).decode()


@pytest.fixture
def make(tmp_path):
    """装好插件的假站点，创建插件的参数可以改。"""
    from contextlib import ExitStack

    with ExitStack() as stack:
        yield lambda **more: stack.enter_context(testing.lab(tmp_path, Safety(**{"key": KEY} | more)))


@pytest.fixture
def lab(make):
    return make()
