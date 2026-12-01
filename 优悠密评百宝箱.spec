# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules

hiddenimports = ['_cffi_backend']
hiddenimports += collect_submodules('cryptotoolbox')
hiddenimports += collect_submodules('gmalg')
hiddenimports += collect_submodules('tongsuopy')


a = Analysis(
    ['run.py'],
    pathex=[],
    binaries=[],
    datas=[('cryptotoolbox/assets', 'cryptotoolbox/assets')],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='优悠密评百宝箱',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    version='version_info.txt',
    icon=['cryptotoolbox\\assets\\app_icon.ico'],
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='优悠密评百宝箱',
)
