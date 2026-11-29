FROM python:3.12-slim

WORKDIR /app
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
