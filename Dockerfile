# google/der-ascii v0.12.0 declares go 1.27.
FROM golang:1.27-bookworm AS der2ascii
COPY cpct/fpkilint/der2ascii.ref /tmp/der2ascii.ref
ENV CGO_ENABLED=0
RUN ref=$(tr -d '[:space:]' < /tmp/der2ascii.ref) \
 && go install -trimpath "github.com/google/der-ascii/cmd/der2ascii@${ref}"

FROM python:3.14-slim

WORKDIR /app/cpct

COPY cpct/requirements.txt /app/cpct/requirements.txt
RUN pip install --no-cache-dir -r /app/cpct/requirements.txt

COPY cpct /app/cpct
COPY --from=der2ascii /go/bin/der2ascii /app/cpct/fpkilint/der2ascii
RUN test -x /app/cpct/fpkilint/der2ascii \
 && test ! -e /app/cpct/fpkilint/der2ascii.exe \
 && test ! -e /app/cpct/fpkilint/der2ascii.darwin

ENV PYTHONUNBUFFERED=1
ENV ROOT_PATH=""

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]
