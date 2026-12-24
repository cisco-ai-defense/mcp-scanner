"""stdio fixture that waits before serving, like a server installed by uvx/npx."""

import sys
import time
from pathlib import Path

time.sleep(float(sys.argv[1]))

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stdio_echo_server import mcp  # noqa: E402

mcp.run()
