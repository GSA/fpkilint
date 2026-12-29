FROM python:3.14-slim

WORKDIR /app/cpct

COPY cpct/requirements.txt /app/cpct/requirements.txt
RUN pip install --no-cache-dir -r /app/cpct/requirements.txt

COPY cpct /app/cpct
RUN chmod +x /app/cpct/fpkilint/der2ascii

ENV PYTHONUNBUFFERED=1
ENV ROOT_PATH=""

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]
