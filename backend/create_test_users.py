#!/usr/bin/env python3
"""
Test User Creation Script

This script creates test users for development and testing purposes.
It creates three users with different roles (admin, editor, viewer) and
provides their login credentials for testing the application.

Usage:
    python create_test_users.py

The script will create users if they don't exist and display their
credentials for easy access during development.
"""

import os
import sys
from pathlib import Path
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash
from datetime import datetime, timezone
import argparse

# Set up base directory and sys.path for absolute imports
BASE_DIR = Path(__file__).resolve().parent
sys.path.append(str(BASE_DIR))

# Load environment variables from .env file
load_dotenv(dotenv_path=BASE_DIR / '.env')

# Import after setup to ensure proper path configuration
from init_db import db
from models import User, UserRole

def get_app_with_db_url(database_url=None):
    from flask import Flask
    if database_url:
        os.environ['DATABASE_URL'] = database_url
    db_url = os.getenv("DATABASE_URL")
    if not db_url or not db_url.startswith("postgresql://"):
        raise RuntimeError("You must provide a valid PostgreSQL DATABASE_URL via --database_url or environment variable.")
    app = Flask(__name__)
    app.config["SQLALCHEMY_DATABASE_URI"] = db_url
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    db.init_app(app)
    return app

def create_test_users():
    """
    Create test users for development and testing.
    
    This function creates three test users with different roles:
    - admin: Full system access
    - editor: Can create, update, and delete entries
    - viewer: Read-only access
    
    Each user is created with a secure password hash and a unique token
    for API access. If a user already exists, it will be skipped.
    
    Returns:
        bool: True if users were created successfully, False otherwise
    """
    # Get database URL from environment variables
    DATABASE_URL = os.getenv("DATABASE_URL")
    if not DATABASE_URL or not DATABASE_URL.startswith("postgresql://"):
        print("Error: Invalid or missing DATABASE_URL. Must be a PostgreSQL URI.")
        return False
    
    # Create Flask app context for database operations
    app = get_app_with_db_url(DATABASE_URL)
    
    with app.app_context():
        # Define test users with their credentials and roles
        test_users = [
            {
                'net_id': 'admin',
                'role': 'admin',
                'password': 'adminpass123'
            },
            {
                'net_id': 'editor',
                'role': 'editor',
                'password': 'editorpass123'
            },
            {
                'net_id': 'viewer',
                'role': 'viewer',
                'password': 'viewerpass123'
            }
        ]
        
        created_users = []
        
        # Process each test user
        for user_data in test_users:
            # Check if user already exists to avoid duplicates
            existing_user = User.query.filter_by(net_id=user_data['net_id']).first()
            if existing_user:
                print(f"User '{user_data['net_id']}' already exists with ID: {existing_user.id}")
                # Add existing user to the list for credential display
                created_users.append({
                    'net_id': user_data['net_id'],
                    'role': user_data['role'],
                    'password': user_data['password'],
                    'id': existing_user.id
                })
                continue
            
            # Create new user with secure password hash
            try:
                new_user = User(
                    net_id=user_data['net_id'],
                    role=UserRole(user_data['role']),
                    added_at=datetime.now(timezone.utc),
                    active=True,
                    needs_password_reset=False,  # Don't require password reset for test users
                    password_hash=generate_password_hash(user_data['password'])
                )
                
                # Add user to database and commit
                db.session.add(new_user)
                db.session.commit()
                
                print(f"Successfully created {user_data['role']} user with ID: {new_user.id}")
                created_users.append({
                    'net_id': user_data['net_id'],
                    'role': user_data['role'],
                    'password': user_data['password'],
                    'id': new_user.id
                })
                
            except Exception as e:
                # Handle any errors during user creation
                print(f"Error creating user {user_data['net_id']}: {e}")
                db.session.rollback()
                continue
        
        # Display results and credentials if users were created
        if created_users:
            print("\n" + "="*50)
            print("TEST USERS CREATED SUCCESSFULLY!")
            print("="*50)
            print("\nLogin credentials for testing:")
            print("-" * 30)
            
            # Display credentials for each user
            for user in created_users:
                print(f"\n{user['role'].upper()} USER:")
                print(f"  Net ID: {user['net_id']}")
                print(f"  Password: {user['password']}")
                print(f"  Role: {user['role']}")
                print(f"  User ID: {user['id']}")
            
            print("\n" + "="*50)
            print("You can now test the frontend with these credentials!")
            print("="*50)
            return True
        else:
            print("No users were created.")
            return False

# Main execution block
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Create test users.")
    parser.add_argument('--database_url', type=str, help='Database URL (overrides env)')
    args = parser.parse_args()
    app = get_app_with_db_url(args.database_url)
    with app.app_context():
        create_test_users()
else:
    app = get_app_with_db_url()
    with app.app_context():
        create_test_users() 