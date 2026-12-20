"""Run the fail-closed preflight for a supervised live hardware run.

Example on the Pi:

    python -m scripts.hardware_preflight --confirm I_UNDERSTAND_AGENTNET_LAB \
        --output dataset/processed/hardware/preflight.json
"""

from hardware_testbed.preflight import main


if __name__ == "__main__":
    raise SystemExit(main())
