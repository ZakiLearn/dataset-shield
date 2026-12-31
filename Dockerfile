FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY dataset_shield/ ./dataset_shield/

RUN pip install --no-cache-dir .

WORKDIR /data

ENTRYPOINT ["dataset-shield"]
CMD ["--help"]
