FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
	iproute2 \
	libpcap0.8 \
	tcpdump \
	&& rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir scapy


WORKDIR /app
COPY pcapture.py .


CMD ["python", "pcapture.py"]

