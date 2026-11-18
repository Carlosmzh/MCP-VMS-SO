"""
tests/test_linux_files_confinement.py - Confinamiento de rutas para herramientas Linux.
"""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from tests.conftest import FakeMCP, FAKE_MACHINE_LINUX, ok_result


def _register_linux_files():
    from tools.linux import files

    mcp = FakeMCP()
    files.register(mcp)
    return mcp, files


def test_upload_file_linux_requires_confirm_no_subprocess():
    mcp, files_mod = _register_linux_files()
    mock_run = MagicMock(side_effect=lambda args, timeout=60: ok_result("MOCK_OK"))

    def _get_machine(name):
        return dict(FAKE_MACHINE_LINUX)

    files_mod.get_machine = _get_machine
    files_mod.run_process = mock_run

    upload = mcp.tools["upload_file_linux"]

    project_root = Path(__file__).resolve().parent.parent
    test_file = project_root / "logs" / "evidence" / "test_upload_tmp.txt"
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text("test content", encoding="utf-8")

    try:
        with pytest.raises(ValueError):
            upload(
                machine="test-linux",
                local_path="logs/evidence/test_upload_tmp.txt",
                remote_path="/tmp/test.txt",
            )

        assert mock_run.call_count == 0
    finally:
        if test_file.exists():
            test_file.unlink()


def test_download_file_linux_requires_confirm_no_subprocess():
    mcp, files_mod = _register_linux_files()
    mock_run = MagicMock(side_effect=lambda args, timeout=60: ok_result("MOCK_OK"))

    def _get_machine(name):
        return dict(FAKE_MACHINE_LINUX)

    files_mod.get_machine = _get_machine
    files_mod.run_process = mock_run

    download = mcp.tools["download_file_linux"]

    with pytest.raises(ValueError):
        download(
            machine="test-linux",
            remote_path="/etc/passwd",
            local_path="logs/evidence/out.txt",
        )

    assert mock_run.call_count == 0


def test_download_file_linux_rejects_windows_system32():
    mcp, files_mod = _register_linux_files()
    mock_run = MagicMock(side_effect=lambda args, timeout=60: ok_result("MOCK_OK"))

    def _get_machine(name):
        return dict(FAKE_MACHINE_LINUX)

    files_mod.get_machine = _get_machine
    files_mod.run_process = mock_run

    download = mcp.tools["download_file_linux"]

    with pytest.raises(ValueError):
        download(
            machine="test-linux",
            remote_path="/etc/passwd",
            local_path=r"C:\Windows\System32\evil.dll",
            confirm=True,
        )

    assert mock_run.call_count == 0


def test_download_file_linux_rejects_traversal_ssh():
    mcp, files_mod = _register_linux_files()
    mock_run = MagicMock(side_effect=lambda args, timeout=60: ok_result("MOCK_OK"))

    def _get_machine(name):
        return dict(FAKE_MACHINE_LINUX)

    files_mod.get_machine = _get_machine
    files_mod.run_process = mock_run

    download = mcp.tools["download_file_linux"]

    with pytest.raises(ValueError):
        download(
            machine="test-linux",
            remote_path="/etc/passwd",
            local_path="../../.ssh/id_rsa",
            confirm=True,
        )

    assert mock_run.call_count == 0


def test_download_file_linux_rejects_unc():
    mcp, files_mod = _register_linux_files()
    mock_run = MagicMock(side_effect=lambda args, timeout=60: ok_result("MOCK_OK"))

    def _get_machine(name):
        return dict(FAKE_MACHINE_LINUX)

    files_mod.get_machine = _get_machine
    files_mod.run_process = mock_run

    download = mcp.tools["download_file_linux"]

    with pytest.raises(ValueError):
        download(
            machine="test-linux",
            remote_path="/etc/passwd",
            local_path=r"\\evil\share\x",
            confirm=True,
        )

    assert mock_run.call_count == 0


def test_download_file_linux_rejects_ads():
    mcp, files_mod = _register_linux_files()
    mock_run = MagicMock(side_effect=lambda args, timeout=60: ok_result("MOCK_OK"))

    def _get_machine(name):
        return dict(FAKE_MACHINE_LINUX)

    files_mod.get_machine = _get_machine
    files_mod.run_process = mock_run

    download = mcp.tools["download_file_linux"]

    with pytest.raises(ValueError):
        download(
            machine="test-linux",
            remote_path="/etc/passwd",
            local_path="logs/evidence/x.txt:hidden",
            confirm=True,
        )

    assert mock_run.call_count == 0


def test_download_file_linux_rejects_con():
    mcp, files_mod = _register_linux_files()
    mock_run = MagicMock(side_effect=lambda args, timeout=60: ok_result("MOCK_OK"))

    def _get_machine(name):
        return dict(FAKE_MACHINE_LINUX)

    files_mod.get_machine = _get_machine
    files_mod.run_process = mock_run

    download = mcp.tools["download_file_linux"]

    with pytest.raises(ValueError):
        download(
            machine="test-linux",
            remote_path="/etc/passwd",
            local_path="logs/evidence/CON",
            confirm=True,
        )

    assert mock_run.call_count == 0


def test_download_file_linux_accepts_valid_path():
    mcp, files_mod = _register_linux_files()
    mock_run = MagicMock(side_effect=lambda args, timeout=60: ok_result("MOCK_OK"))

    def _get_machine(name):
        return dict(FAKE_MACHINE_LINUX)

    files_mod.get_machine = _get_machine
    files_mod.run_process = mock_run

    download = mcp.tools["download_file_linux"]

    # Clean up if exists
    project_root = Path(__file__).resolve().parent.parent
    test_file = project_root / "logs" / "evidence" / "some-new-file.txt"
    if test_file.exists():
        test_file.unlink()

    try:
        result = download(
            machine="test-linux",
            remote_path="/etc/passwd",
            local_path="logs/evidence/some-new-file.txt",
            confirm=True,
        )
        assert mock_run.call_count == 1
    finally:
        if test_file.exists():
            test_file.unlink()


def test_download_file_linux_refuses_to_overwrite_existing_file():
    mcp, files_mod = _register_linux_files()
    mock_run = MagicMock(side_effect=lambda args, timeout=60: ok_result("MOCK_OK"))

    def _get_machine(name):
        return dict(FAKE_MACHINE_LINUX)

    files_mod.get_machine = _get_machine
    files_mod.run_process = mock_run

    download = mcp.tools["download_file_linux"]

    project_root = Path(__file__).resolve().parent.parent
    test_file = project_root / "logs" / "evidence" / "existing.txt"
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text("existing", encoding="utf-8")

    try:
        with pytest.raises(ValueError):
            download(
                machine="test-linux",
                remote_path="/etc/passwd",
                local_path="logs/evidence/existing.txt",
                confirm=True,
            )
        assert mock_run.call_count == 0
    finally:
        if test_file.exists():
            test_file.unlink()


def test_upload_file_linux_rejects_ssh_key():
    mcp, files_mod = _register_linux_files()
    mock_run = MagicMock(side_effect=lambda args, timeout=60: ok_result("MOCK_OK"))

    def _get_machine(name):
        return dict(FAKE_MACHINE_LINUX)

    files_mod.get_machine = _get_machine
    files_mod.run_process = mock_run

    upload = mcp.tools["upload_file_linux"]

    with pytest.raises(ValueError):
        upload(
            machine="test-linux",
            local_path="~/.ssh/id_rsa",
            remote_path="/tmp/id_rsa",
            confirm=True,
        )

    assert mock_run.call_count == 0


def test_upload_file_linux_rejects_aws_credentials():
    mcp, files_mod = _register_linux_files()
    mock_run = MagicMock(side_effect=lambda args, timeout=60: ok_result("MOCK_OK"))

    def _get_machine(name):
        return dict(FAKE_MACHINE_LINUX)

    files_mod.get_machine = _get_machine
    files_mod.run_process = mock_run

    upload = mcp.tools["upload_file_linux"]

    with pytest.raises(ValueError):
        upload(
            machine="test-linux",
            local_path="~/.aws/credentials",
            remote_path="/tmp/creds",
            confirm=True,
        )

    assert mock_run.call_count == 0


def test_upload_file_linux_accepts_file_inside_project():
    mcp, files_mod = _register_linux_files()
    mock_run = MagicMock(side_effect=lambda args, timeout=60: ok_result("MOCK_OK"))

    def _get_machine(name):
        return dict(FAKE_MACHINE_LINUX)

    files_mod.get_machine = _get_machine
    files_mod.run_process = mock_run

    upload = mcp.tools["upload_file_linux"]

    project_root = Path(__file__).resolve().parent.parent
    test_file = project_root / "logs" / "evidence" / "test_upload_ok.txt"
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text("test", encoding="utf-8")

    try:
        result = upload(
            machine="test-linux",
            local_path="logs/evidence/test_upload_ok.txt",
            remote_path="/tmp/test.txt",
            confirm=True,
        )
        assert mock_run.call_count == 1
    finally:
        if test_file.exists():
            test_file.unlink()
