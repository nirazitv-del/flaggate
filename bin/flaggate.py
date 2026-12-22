#!/usr/bin/env python3
"""Zero-install launcher for FlagGate."""

from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from flaggate.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
