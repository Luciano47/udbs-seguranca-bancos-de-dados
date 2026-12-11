FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/udbs
RUN apt-get update && apt-get install -y --no-install-recommends gcc g++ unixodbc-dev libaio1 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY docs ./docs
RUN useradd --create-home --uid 10001 udbs && chown -R udbs:udbs /srv/udbs
USER udbs
EXPOSE 8080
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
