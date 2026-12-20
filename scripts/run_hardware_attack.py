"""Run one explicitly selected real-network hardware attack attempt."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hardware_testbed.live_attacks import main


if __name__ == "__main__":
    raise SystemExit(main())
