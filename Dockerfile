FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && mkdir -p /app/data \
    && chown 10001:10001 /app/data
COPY cybershield/ cybershield/
COPY config/ config/

USER 10001:10001
EXPOSE 8080
CMD ["python", "-m", "cybershield"]
