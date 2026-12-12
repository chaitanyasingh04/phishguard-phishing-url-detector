FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src ./src
COPY static ./static
COPY scripts ./scripts
COPY data ./data

# Train at build time. Swap data/sample_urls.csv for a real dataset (see README).
ARG TRAIN_DATA=data/sample_urls.csv
RUN python -m phishdetect.train --data ${TRAIN_DATA} --out models/model.joblib > /dev/null

RUN useradd -m app && chown -R app /app
USER app

EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request as u; u.urlopen('http://localhost:8000/health')" || exit 1
CMD ["uvicorn", "phishdetect.api:app", "--host", "0.0.0.0", "--port", "8000"]
