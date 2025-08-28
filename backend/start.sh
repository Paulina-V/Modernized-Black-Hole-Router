#!/bin/bash
# Application Startup Script
#
# This script initializes and starts the Flask application with all necessary
# setup steps including database creation, data generation, and user creation.
# It ensures all required environment variables are present and handles errors
# gracefully with informative messages.

set -e  # Exit immediately if any command fails

# Change to the script's directory to ensure relative paths work correctly
cd "$(dirname "$0")"

# Optional: Print working directory for debugging purposes
echo "📁 Working directory: $(pwd)"

# Validate required environment variables are present
# These are critical for the application to function properly
: "${DATABASE_URL:?❌ DATABASE_URL not set}"
: "${SECRET_KEY:?❌ SECRET_KEY not set}"
: "${JWT_SECRET:?❌ JWT_SECRET not set}"
: "${JWT_ALGORITHM:?❌ JWT_ALGORITHM not set}"

# Configure Flask environment variables for production deployment
export FLASK_APP=app.py
export FLASK_RUN_HOST=0.0.0.0  # Allow external connections
export FLASK_RUN_PORT=8080     # Default port
export FLASK_ENV=production    # Production environment

echo "📂 Step 1: Creating database tables..."
# Create all database tables using SQLAlchemy models
python db/create_tables.py || { echo "❌ Failed at create_tables.py"; exit 1; }

echo "📁 Step 2a: Generating data..."
# Generate sample data for testing and demonstration
python db/data/datagen.py || { echo "❌ Failed at datagen.py"; exit 1; }

echo "📁 Step 2b: Loading data..."
# Load the generated data into the database
python db/data/loadData.py || { echo "❌ Failed at loadData.py"; exit 1; }

# Optional: Create test users if the script exists
# This is useful for development and testing environments
if [ -f create_test_users.py ]; then
  echo "👥 Step 2c: Creating test users..."
  python create_test_users.py || { echo "❌ Failed at create_test_users.py"; exit 1; }
fi

echo "🚀 Step 3: Starting Flask app..."
# Start the Flask application using python app.py to execute the __main__ block
python app.py