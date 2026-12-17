"""IDA -S entry point for an explicitly launched GUI opening."""

import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ida_mcp_extended.lifecycle.gui_adapter import start

start(os.environ["EXTENDED_GUI_REGISTRY"])
