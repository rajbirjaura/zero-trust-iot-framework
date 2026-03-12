from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import zipfile


ROOT = Path(__file__).resolve().parent.parent


def test_create_download_bundle() -> None:
    dist = ROOT / "dist"
    before = set(dist.glob("zt-iot-framework-*.zip")) if dist.exists() else set()

    proc = subprocess.run(
        [sys.executable, "scripts/create_download_bundle.py"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    bundle_path = Path(proc.stdout.strip())
    assert bundle_path.exists()

    after = set(dist.glob("zt-iot-framework-*.zip"))
    created = sorted(after - before)
    assert created

    with zipfile.ZipFile(bundle_path, "r") as archive:
        names = set(archive.namelist())
        assert "zt-iot-framework/README.md" in names
        assert "zt-iot-framework/pyproject.toml" in names
        assert "zt-iot-framework/src/zt_iot/security.py" in names

    bundle_path.unlink()
