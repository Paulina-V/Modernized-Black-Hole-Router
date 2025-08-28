"""
Database Table Creation Script

This script creates all database tables defined in the SQLAlchemy models.
It is used during application initialization and deployment to ensure
the database schema is properly set up.

The script creates a Flask application context and uses SQLAlchemy's
create_all() method to generate all tables based on the model definitions.
"""

import sys
import os

# Add project root to sys.path for absolute imports
# This allows importing modules from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Import Flask app factory and database instance
from app import create_app
from init_db import db
from models import *  # Import all models to ensure they're registered with SQLAlchemy

# Create the Flask application instance
# This sets up the database connection and configuration
app = create_app()

# Execute database operations within Flask application context
with app.app_context():
    # WARNING: Uncomment the following line to reset the database
    # This will delete all existing data - use with caution in production
    # db.drop_all()
    
    print("Creating database tables...")
    # Create all tables defined in the SQLAlchemy models
    # This includes: users, blocklist, safelist, historical, block_history, user_tokens
    db.create_all()
    print("Tables created successfully")