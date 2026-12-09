import os
from pathlib import Path

import pytest
import pytest_asyncio

from tests.database_template import build_empty_database_template


@pytest.fixture(scope="session", autouse=True)
def english_installer_output():
    """install.py follows the host's locale; tests read its English wording wherever they run.

    Session-wide and without the function ``monkeypatch``: requesting that from an autouse
    fixture sets it up before ``tmp_path`` and tears it down after, so a test that patches
    ``os.open`` would still have it patched while ``tmp_path`` is removed.
    """
    previous = os.environ.get("JTOZ_LANG")
    os.environ["JTOZ_LANG"] = "en"
    yield
    if previous is None:
        os.environ.pop("JTOZ_LANG", None)
    else:
        os.environ["JTOZ_LANG"] = previous


@pytest_asyncio.fixture(scope="session", loop_scope="session")
async def empty_database_template(tmp_path_factory):
    path = tmp_path_factory.mktemp("empty-current-schema") / "template.db"
    return await build_empty_database_template(path)


@pytest_asyncio.fixture
async def db(tmp_path: Path, empty_database_template):
    value = await empty_database_template.database(tmp_path / "test.db")
    try:
        yield value
    finally:
        await value.close()
