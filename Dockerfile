# der2ascii version comes from tools/der2ascii/go.mod (Dependabot gomod).
FROM golang:1.27-bookworm AS der2ascii
WORKDIR /src
COPY tools/der2ascii/go.mod tools/der2ascii/go.sum ./
ENV CGO_ENABLED=0
RUN go install -trimpath github.com/google/der-ascii/cmd/der2ascii

FROM node:24-bookworm-slim AS js-vendor
WORKDIR /web
COPY cpct/package.json cpct/package-lock.json ./
COPY cpct/scripts/sync-vendor.sh ./sync-vendor.sh
RUN npm ci --omit=dev --ignore-scripts \
 && sh ./sync-vendor.sh /web/node_modules /web/static

FROM python:3.15-slim

WORKDIR /app/cpct

COPY cpct/requirements.txt /app/cpct/requirements.txt
RUN pip install --no-cache-dir -r /app/cpct/requirements.txt

COPY cpct /app/cpct
COPY --from=js-vendor /web/static/dropzone.js /app/cpct/profiles/static/dropzone.js
COPY --from=js-vendor /web/static/vendor/ /app/cpct/profiles/static/vendor/
COPY --from=der2ascii /go/bin/der2ascii /app/cpct/fpkilint/der2ascii
RUN test -x /app/cpct/fpkilint/der2ascii \
 && test ! -e /app/cpct/fpkilint/der2ascii.exe \
 && test ! -e /app/cpct/fpkilint/der2ascii.darwin

ENV PYTHONUNBUFFERED=1
ENV ROOT_PATH=""

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]
