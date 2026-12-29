FROM python:3.14-slim

WORKDIR /app/cpct

COPY cpct/requirements.txt /app/cpct/requirements.txt
RUN pip install --no-cache-dir -r /app/cpct/requirements.txt

COPY cpct /app/cpct
# Linux-only helper. Windows (.exe) and macOS (.darwin) builds are not part of this image.
RUN test -x /app/cpct/fpkilint/der2ascii || chmod +x /app/cpct/fpkilint/der2ascii
RUN test ! -e /app/cpct/fpkilint/der2ascii.exe && test ! -e /app/cpct/fpkilint/der2ascii.darwin

ENV PYTHONUNBUFFERED=1
ENV ROOT_PATH=""

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]
