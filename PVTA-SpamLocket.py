#!/usr/bin/env python3
# coding: utf-8
"""Clean CLI entrypoint for PVTA spamlocket."""

from __future__ import annotations

import sys

if sys.version_info < (3, 12):
    sys.stderr.write(
        f"[!] Python 3.12+ is required (detected {sys.version.split()[0]}).\n"
    )
    raise SystemExit(1)

from pvta_spamlocket.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
