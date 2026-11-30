FROM python:3.12-slim

WORKDIR /app

# For QR codes and text in pictures.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libzbar0 tesseract-ocr \
    && rm -rf /var/lib/apt/lists/*
COPY requirements-images.txt .
RUN pip install --no-cache-dir -r requirements-images.txt

COPY mailwarden ./mailwarden

# An ordinary user that can write only the two folders it needs.
RUN useradd --create-home --uid 10001 warden \
    && mkdir -p /app/data /app/mailbox \
    && chown warden:warden /app/data /app/mailbox
USER warden

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    MAILWARDEN_MONITOR_BIND=0.0.0.0
EXPOSE 8765
CMD ["python", "-m", "mailwarden", "run", "--monitor", "--pace", "0.4"]
