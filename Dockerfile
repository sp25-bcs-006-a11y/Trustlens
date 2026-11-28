FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/extensionguard
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn==22.0.0
COPY . .
RUN useradd -m eg && mkdir -p instance logs && chown -R eg:eg instance logs
USER eg
EXPOSE 8000
# One worker keeps the in-memory rate limits and caches consistent; add threads for concurrency.
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "8", "--timeout", "60", "app:app"]
