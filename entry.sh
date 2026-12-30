#!/bin/sh
set -eu
: "${IDENTITY_DSN:?}" "${SIGNING_FILE:?}" "${IDENTITY_ISSUER:?}" "${SIGNING_KID:?}" "${DELIVERY_KEY:?}"
exec uvicorn identity_api:app --no-proxy-headers --no-access-log --host 0.0.0.0 --port 8001 \
  --ssl-certfile "${TLS_CERT_FILE:?}" --ssl-keyfile "${TLS_KEY_FILE:?}"
