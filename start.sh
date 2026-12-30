#!/bin/sh
# Builds and starts CPCT on Mac or Linux. Docker Desktop must be running.
cd "$(dirname "$0")" || exit 1
docker compose up --build --detach --wait --force-recreate || {
    echo "CPCT could not start. Check that Docker Desktop is running and that nothing else is using port 8000."
    exit 1
}
echo "CPCT is running at http://127.0.0.1:8000"
