FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && addgroup --system oacp \
    && adduser --system --ingroup oacp oacp

COPY alembic.ini .
COPY alembic ./alembic
COPY app ./app
COPY policies ./policies

RUN chown -R oacp:oacp /app
USER oacp

EXPOSE 8000

CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
