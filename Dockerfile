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
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY . .

CMD ["python", "scripts/rebuild.py", "--smoke"]
