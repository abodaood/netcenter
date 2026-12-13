# -*- mode: python ; coding: utf-8 -*-
# PyInstaller — يبني مجلد NetCenter\ (onedir) لنسخة ويندوز
import os
from PyInstaller.utils.hooks import collect_all, collect_submodules
R = os.path.abspath(os.path.join(SPECPATH, '..'))
J = lambda *p: os.path.join(R, *p)

datas = [(J('web'), 'web'), (J('tools'), 'tools')]
binaries = []
hidden = ['waitress', 'segno', 'keyring.backends.Windows', 'librouteros', 'webview.platforms.edgechromium', 'clr']
for pkg in ('huawei_lte_api', 'manuf', 'tplinkrouterc6u', 'keyring', 'webview'):
    d, b, h = collect_all(pkg)
    datas += d; binaries += b; hidden += h
hidden += collect_submodules('flask')

a = Analysis([J('desktop.py')], pathex=[R], binaries=binaries, datas=datas, hiddenimports=hidden,
             excludes=['tkinter', 'matplotlib', 'numpy', 'PyQt5', 'PySide6'], noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name='NetCenter', icon=J('web', 'netcenter.ico'),
          console=False, uac_admin=False, version=os.path.join(SPECPATH, 'version.txt'))
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name='NetCenter')
