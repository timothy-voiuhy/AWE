"""AWE web backend."""

# The proxy, parsers, and routing policy are shared with the desktop runtime.
# Editable development installs also need these modules before app startup.
import os
from pathlib import Path
import sys

_shared = Path(os.environ.get("AWE_LEGACY_SRC_DIR", Path(__file__).resolve().parents[2] / "src"))
if _shared.is_dir() and str(_shared) not in sys.path:
    sys.path.insert(0, str(_shared))

__version__ = "0.1.0"

