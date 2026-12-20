# P5 hardware evaluation

`scripts/p5_hardware_stack.py` implements the P5 stack in a separate output
area. It reads the finalized software release and the hardware-simulator
feature table but does not modify software datasets, models or experiment
results.

Implemented components:

- Random Forest comparison and an MLP baseline with StandardScaler, seed 42,
  hidden layers `(64, 32)`, early stopping and documented output.
- A PyTorch 1D-CNN packet-sequence architecture using signed direction,
  packet length, inter-arrival time and cumulative bytes. Addresses and ports
  are excluded/masked by design.
- SHAP TreeExplainer output for the Random Forest.
- H1 candidate aggregate/protocol comparison.
- H3 descriptive software-trained MLP scoring on the ten-session
  HardwareSimulator table.

The pipeline deliberately does not claim final H2 or H3 success: H2 needs a
full held-out TLS sequence training/evaluation, and the current hardware set is
simulator traffic rather than physical-device data. P6 confidence intervals
and generalization matrices remain separate tasks.

Run:

```sh
python scripts/p5_hardware_stack.py
```
