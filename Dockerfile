# Reproducible software-testbed and analysis environment.
# Hardware capture remains native on the Raspberry Pi because it needs the
# host's wireless interface and dumpcap permissions.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /workspace

# TShark is useful for offline parsing. Capture itself remains on the host.
RUN apt-get update \
    && apt-get install -y --no-install-recommends tshark \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt requirements.txt
# PyPI's Linux wheels for the pinned torch/xgboost versions may pull CUDA/NCCL
# packages. The analysis image is CPU-oriented, so install those two packages
# explicitly without their optional GPU dependency chains.
RUN sed '/^torch==/d; /^xgboost==/d' requirements.txt > /tmp/requirements-container.txt \
    && python -m pip install --no-cache-dir -r /tmp/requirements-container.txt \
    && python -m pip install --no-cache-dir --no-deps xgboost==3.4.1 \
    && python -m pip install --no-cache-dir torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu

COPY . .

CMD ["python", "scripts/rebuild.py", "--smoke"]
