FROM python:3.12-slim

RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY app.py .
COPY api ./api
COPY storage ./storage
COPY intelligence ./intelligence
COPY scanner ./scanner
RUN useradd --create-home appuser
USER appuser
EXPOSE 5000
# --preload creates database tables once, before the workers start.
CMD ["gunicorn", "--preload", "--workers", "2", "--bind", "0.0.0.0:5000", "app:app"]
