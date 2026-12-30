# PyInstaller spec: builds two single-file executables from the same code.
#   NetMerge.exe        - no console window, lives in the system tray (the normal app)
#   NetMerge_Debug.exe  - same app with a console window that shows errors (use it if NetMerge.exe misbehaves)
import sys
from PyInstaller.utils.hooks import collect_submodules

is_win = sys.platform == "win32"
icon = "assets/netmerge.ico" if is_win else None
hidden = collect_submodules("pystray") + ["PIL._tkinter_finder"]

a = Analysis(
    ["app.py"],
    pathex=["."],
    datas=[("ui", "ui"), ("assets", "assets")],
    hiddenimports=hidden + ["psutil"],
    excludes=["tkinter", "matplotlib", "numpy", "pandas", "scipy", "webview", "clr", "pythonnet"],
    noarchive=False,
)
pyz = PYZ(a.pure)

def make(name, console):
    return EXE(pyz, a.scripts, a.binaries, a.datas, [],
               name=name, console=console, icon=icon, upx=False, runtime_tmpdir=None)

exe_app = make("NetMerge", False)
exe_dbg = make("NetMerge_Debug", True)
