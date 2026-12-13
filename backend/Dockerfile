FROM eclipse-temurin:25-jdk-noble

ARG GHIDRA_VERSION=12.2
ARG GHIDRA_BUILD=20261016
ARG GHIDRA_SHA256=2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67

ENV GHIDRA_HOME=/opt/ghidra/current GHIDRA_MAXMEM=2G PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip passwd python3 python3-venv libglib2.0-0 libstdc++6 libgcc-s1 libfontconfig1 libxrender1 libxtst6 libxi6 libxext6 libx11-6 && rm -rf /var/lib/apt/lists/* && mkdir -p /opt/ghidra /tmp/ghidra-download && curl --fail --location --retry 3 "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_BUILD}.zip" -o /tmp/ghidra-download/ghidra.zip && echo "${GHIDRA_SHA256}  /tmp/ghidra-download/ghidra.zip" | sha256sum --check - && unzip -q /tmp/ghidra-download/ghidra.zip -d /opt/ghidra && mv "/opt/ghidra/ghidra_${GHIDRA_VERSION}_PUBLIC" /opt/ghidra/current && rm -rf /tmp/ghidra-download

WORKDIR /app
COPY requirements.txt .
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt
ENV PATH="/opt/venv/bin:${PATH}"
COPY app.py ./app.py
COPY scripts ./scripts
RUN useradd --system --uid 10001 --create-home appuser && mkdir -p /tmp/ghidra-jobs && chown -R appuser:appuser /app /tmp/ghidra-jobs /opt/ghidra
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=120s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
