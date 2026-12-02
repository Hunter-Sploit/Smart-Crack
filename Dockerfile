FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1

# Debian's John package may lack Jumbo features. Hashcat has a CPU OpenCL runtime.
RUN apt-get update && apt-get install -y --no-install-recommends \
    hashcat \
    john \
    john-data \
    pocl-opencl-icd \
    clinfo \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY . /app/
RUN pip install --no-cache-dir . pytest pytest-mock

ENTRYPOINT ["python", "-m", "smartcrack"]
CMD ["--help"]
