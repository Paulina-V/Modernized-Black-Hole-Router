# Dockerfile for Flask Application
#
# This Dockerfile creates a containerized version of the Flask application
# with all necessary dependencies and configuration for production deployment.

# Use official lightweight Python image as base
# Slim version reduces image size while maintaining functionality
FROM python:3.10-slim

# Set the working directory inside the container
# All subsequent commands will be executed from this directory
WORKDIR /app

# Install system dependencies needed for psycopg2 and other packages
RUN apt-get update && apt-get install -y \
    gcc \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements file and install Python dependencies
# This is done before copying the entire project to leverage Docker layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the entire project into the container
# This includes all source code, templates, and static files
COPY . .

# Ensure the backend start script has execute permissions
# This is necessary for the script to run when the container starts
RUN chmod +x backend/start.sh

# Expose port 8080 for external access
# This port will be mapped to the host in docker-compose.yml
EXPOSE 8080

# Environment variables will be provided via docker-compose or .env file
# No need to define them here as they should be configurable per environment

# Start the application using the backend startup script
# This script handles database initialization and Flask startup
CMD ["./backend/start.sh"]