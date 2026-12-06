# KD Box Dashboard on StartOS: the dashboard and the OpenSSH client, in one small image.
# Build from the repository's top folder:
#
#   docker build -f server/Dockerfile -t kdbox-dashboard .
#
# Python's standard library only: no packages are installed beyond openssh-client, which the dashboard runs
# to reach each miner. Root, as on StartOS the data volume and the Set Password action write as root.

FROM python:3.12-slim-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*
ENV PYTHONUNBUFFERED=1 \
    KDBOX_HOST=0.0.0.0 \
    KDBOX_PORT=8080 \
    KDBOX_DATA_DIR=/data
WORKDIR /app
COPY kdbox_dashboard.py icon.png ./
RUN mkdir -p /data
EXPOSE 8080
VOLUME ["/data"]
CMD ["python3", "/app/kdbox_dashboard.py", "--no-browser"]
