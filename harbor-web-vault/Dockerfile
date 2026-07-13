FROM python:3.12-slim

WORKDIR /app
COPY server.py ./
COPY web ./web

RUN useradd --create-home --uid 10001 vault
USER vault

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8080
EXPOSE 8080
CMD ["python", "server.py"]
