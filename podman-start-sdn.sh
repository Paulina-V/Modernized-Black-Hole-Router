#!/bin/bash
set -e

echo "🚀 Starting Fake SDN service..."

# Check if the image already exists
if podman image exists blackhole-base:latest; then
    echo "✅ Using existing blackhole-base image (skipping build)"
    podman-compose -p sdn -f podman-compose-sdn.yml up -d
else
    echo "🔨 Building blackhole-base image..."
    podman-compose -p sdn -f podman-compose-sdn.yml up --build -d
fi 