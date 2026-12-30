FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CPCT_LOCAL=1

WORKDIR /app/cpct

COPY cpct/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY cpct ./
RUN python manage.py collectstatic --noinput \
    && useradd --system app

USER app
EXPOSE 8000
CMD ["gunicorn", "cpct.wsgi", "--bind", "0.0.0.0:8000", "--workers", "2"]
