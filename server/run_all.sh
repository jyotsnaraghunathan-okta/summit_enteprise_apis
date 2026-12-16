#!/bin/sh
# Starts both Summit APIs: customers on :8001 (API key), inventory/operations on :8002 (Okta JWT)
#   SUMMIT_API_KEYS  comma-separated valid API keys for the Customers API
#   SUMMIT_AUDIENCE  audience configured on the Okta authorization server for the Inventory API
: "${SUMMIT_API_KEYS:?Set SUMMIT_API_KEYS, e.g. export SUMMIT_API_KEYS=\"$(openssl rand -hex 24)\"}"
: "${SUMMIT_AUDIENCE:?Set SUMMIT_AUDIENCE, e.g. export SUMMIT_AUDIENCE=api://summit-inventory}"
cd "$(dirname "$0")"
python3 -I mock_server.py ../summit/summit-customers-API.json 8001 &
python3 -I mock_server.py ../summit/summit-operations-service-openapi.json 8002 &
wait
