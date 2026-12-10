FROM python:3.12-slim

WORKDIR /app

COPY requirements-cloud.txt ./
RUN pip install --no-cache-dir -r requirements-cloud.txt

COPY app.py license_check.py ./
COPY static ./static

ENV NEXTTRANSIT_SAAS_MODE=1
ENV NEXTTRANSIT_SECURE_COOKIE=1

CMD ["sh", "-c", "waitress-serve --listen=0.0.0.0:${PORT:-8080} --call app:create_app"]
