"""Shared fixtures for the real-server tests."""

import os
import shutil
from collections.abc import Iterator
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest


@pytest.fixture(scope="session")
def stack_bins(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[Path, Path]]:
    """Pin one private copy per pytest worker, even if Cargo rebuilds during a test."""
    if os.environ.get("ATTENUO_INTEGRATION") != "1":
        pytest.skip("set ATTENUO_INTEGRATION=1 to run")
    from tests.test_integration import binaries

    server, fake = binaries()
    # Keep logs and configs in pytest's retained directories, but release the large
    # executables as soon as all dependent stacks have stopped.
    with TemporaryDirectory(dir=tmp_path_factory.getbasetemp()) as directory:
        root = Path(directory)
        server_bin, fake_bin = root / "attenuo-server", root / "fake_mcp"
        shutil.copy2(server, server_bin)
        shutil.copy2(fake, fake_bin)
        yield server_bin, fake_bin
