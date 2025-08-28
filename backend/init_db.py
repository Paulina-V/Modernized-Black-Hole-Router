"""
Database Initialization Module

This module initializes the SQLAlchemy database object that will be used
throughout the application. It creates a single database instance that
can be imported and used by other modules.

The database object is configured with the Flask application in app.py
and provides the ORM interface for all database operations.
"""

from flask_sqlalchemy import SQLAlchemy

# Create the SQLAlchemy database instance
# This will be initialized with the Flask app in app.py
db = SQLAlchemy()