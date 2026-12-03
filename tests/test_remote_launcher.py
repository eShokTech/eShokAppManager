# ruff: noqa: I001
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
REMOTE_LAUNCHER = REPO_ROOT / "scripts" / "iniciar_eshok_red_remota.ps1"


def test_remote_launcher_resolves_existing_data_directory_without_python_c() -> None:
    script = REMOTE_LAUNCHER.read_text(encoding="utf-8")

    assert "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\eShokAppManager\\Parameters" in script
    assert 'Get-ItemProperty -LiteralPath $ServiceParametersKey -Name "DataDirectory"' in script
    assert "ESHOK_APP_MANAGER_DATA" in script
    assert "app-manager.sqlite3" in script
    assert "$env:ESHOK_APP_MANAGER_DATA = $DataDirectory" in script
    assert "GetEnvironmentVariable" not in script
    assert "No usaré el perfil del usuario como respaldo" in script
    assert "python.exe -c" not in script
    assert "windows_service import read_service_data_directory" not in script


def test_remote_launcher_never_creates_a_fallback_database_directory() -> None:
    script = REMOTE_LAUNCHER.read_text(encoding="utf-8")

    assert "No crearé otra base" in script
    assert 'Test-Path -LiteralPath $DatabasePath -PathType Leaf' in script
    assert 'New-Item -ItemType Directory -Path $DataDirectory' not in script


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell parser is only available on Windows")
def test_remote_launcher_has_valid_powershell_syntax() -> None:
    powershell = shutil.which("powershell.exe") or shutil.which("powershell")
    if not powershell:
        pytest.skip("Windows PowerShell is not installed on this runner")

    path_literal = str(REMOTE_LAUNCHER).replace("'", "''")
    command = (
        "$tokens = $null; $errors = $null; "
        f"[System.Management.Automation.Language.Parser]::ParseFile('{path_literal}', "
        "[ref]$tokens, [ref]$errors) > $null; "
        "if ($errors.Count -gt 0) { "
        "$errors | ForEach-Object { Write-Error $_.Message }; exit 1 "
        "}"
    )
    result = subprocess.run(
        [powershell, "-NoLogo", "-NoProfile", "-Command", command],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )

    assert result.returncode == 0, result.stdout + result.stderr
