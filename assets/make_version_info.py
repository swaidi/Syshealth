"""Writes a Windows version-info file for PyInstaller (--version-file).

It puts the publisher and version into the .exe's file properties (Details tab).
Usage: python assets/make_version_info.py <output file> <original file name> <description>
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from core.version import VERSION

TEMPLATE = """VSVersionInfo(
  ffi=FixedFileInfo(filevers=({a}, {b}, {c}, 0), prodvers=({a}, {b}, {c}, 0), mask=0x3f, flags=0x0,
                    OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'A.T.Grep'),
      StringStruct('FileDescription', '{desc}'),
      StringStruct('FileVersion', '{ver}'),
      StringStruct('InternalName', 'SysHealth'),
      StringStruct('LegalCopyright', 'Copyright (c) 2026 Swaidi (trading as A.T.Grep)'),
      StringStruct('OriginalFilename', '{name}'),
      StringStruct('ProductName', 'SysHealth'),
      StringStruct('ProductVersion', '{ver}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""


def main(out, name, desc):
    parts = [int(x) for x in re.findall(r"\d+", VERSION)[:3]]
    parts += [0] * (3 - len(parts))
    with open(out, "w", encoding="utf-8") as f:
        f.write(TEMPLATE.format(a=parts[0], b=parts[1], c=parts[2], ver=VERSION, name=name, desc=desc))


if __name__ == "__main__":
    main(*sys.argv[1:4])
