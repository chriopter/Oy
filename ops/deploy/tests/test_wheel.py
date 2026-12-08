"""The oy-deploy wheel on its own (the release's oy_deploy-*.whl, no checkout beside it): installed into a clean venv, every
file the admin and backup plans send to a node is found inside the installed package, and the commands answer."""

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CHECK = r"""
import sys
from pathlib import Path
from oy_deploy import config, steps
pkg = Path(config.__file__).resolve().parent
want = [config.BACKUP_SCRIPT, steps.NODE_STATS_SRC]
want += [steps.ADMIN_SRC / f for f in steps.ADMIN_FILES]
want += [steps.ADMIN_SRC / "systemd" / u for u in steps.ADMIN_UNITS]
missing = [str(p) for p in want if not p.is_file()]
outside = [str(p) for p in want if pkg not in p.resolve().parents]
assert not missing, f"not in the wheel: {missing}"
assert not outside, f"taken from outside the installed package: {outside}"
print("ok", len(want))
"""


def run(*cmd, cwd=None):
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd, timeout=600)
    assert r.returncode == 0, f"{cmd}: {r.stdout}\n{r.stderr}"
    return r.stdout


def test_the_wheel_alone_carries_the_admin_and_the_backup_script(tmp_path):
    out, venv = tmp_path / "dist", tmp_path / "venv"
    uv = shutil.which("uv")
    if uv:
        run(uv, "build", "-q", "--wheel", "--out-dir", str(out), str(ROOT))
        run(uv, "venv", "-q", str(venv))
        wheel = next(out.glob("oy_deploy-*.whl"))
        run(uv, "pip", "install", "-q", "--python", str(venv / "bin" / "python"), str(wheel))
    else:
        run(sys.executable, "-m", "pip", "wheel", "-q", "--no-deps", "-w", str(out), str(ROOT))
        run(sys.executable, "-m", "venv", str(venv))
        wheel = next(out.glob("oy_deploy-*.whl"))
        run(str(venv / "bin" / "python"), "-m", "pip", "install", "-q", str(wheel))
    # Run away from the repository, so nothing can come from the checkout.
    assert run(str(venv / "bin" / "python"), "-c", CHECK, cwd=tmp_path).startswith("ok")
    exe = str(venv / "bin" / "oy-deploy")
    assert "admin" in run(exe, "admin", "--help", cwd=tmp_path)
    run(exe, "backup", "install", "--help", cwd=tmp_path)
