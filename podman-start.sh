#!/bin/bash
set -e

echo "🚀 Starting Modernizing Black Hole stack (main services only)..."
if [ -f .env ]; then
  echo "✅ Found .env file."
else
  echo "❌ .env file not found!"
  exit 1
fi

# Stop and remove all containers from the main stack
podman-compose -p main -f podman-compose.yml down

# Build and start the main stack
podman-compose -p main -f podman-compose.yml up --build -d