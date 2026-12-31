FROM python:3.11-slim AS workload

RUN apt-get update && apt-get install -y \
    iputils-ping \
    iproute2 \
    curl \
    netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements_workload.txt ./
RUN pip install --no-cache-dir -r requirements_workload.txt

EXPOSE 8080
EXPOSE 53/udp

CMD ["python3", "/src/workload/server_app.py"]

FROM workload AS effectiveness
RUN apt-get update && apt-get install -y --no-install-recommends iptables \
    && rm -rf /var/lib/apt/lists/*

FROM workload AS default
