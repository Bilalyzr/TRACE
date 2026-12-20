FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    fonts-lohit-taml \
    fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml /app/pyproject.toml
COPY src /app/src

RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir .

EXPOSE 8099

CMD ["uvicorn", "scam_range.app:app", "--host", "0.0.0.0", "--port", "8099"]
