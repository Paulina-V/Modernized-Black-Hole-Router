"""
Data Loading Script

This script loads generated CSV data into the database tables.
It handles all data types including users, blocklist, safelist, historical records,
block history, and user tokens with proper validation and duplicate checking.

The script is designed to be idempotent - it can be run multiple times safely
without creating duplicate entries.
"""

import csv
from datetime import datetime
import sys, os
import random

# Add project root to path for absolute imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))
from models import User, Blocklist, Safelist, Historical, BlockHistory, UserToken, UserRole
from init_db import db
import app as flask_app_module
app = flask_app_module.create_app()
from sqlalchemy.exc import IntegrityError

# Define base path for CSV files
base_path = os.path.dirname(__file__)

def str_to_bool(s):
    """
    Convert string representation to boolean value.
    
    Handles various string formats that represent boolean values
    including 'true', '1', 'yes' for True and any other value for False.
    
    Args:
        s: String value to convert to boolean
    
    Returns:
        bool: True if string represents a positive boolean, False otherwise
    """
    return str(s).strip().lower() in ['true', '1', 'yes']

def load_users():
    """
    Load user data from Users.csv into the database.
    
    Creates user records with proper role assignment and authentication
    credentials. Skips existing users to prevent duplicates.
    """
    with app.app_context(), open(os.path.join(base_path, "Users.csv"), newline='') as file:
        reader = csv.DictReader(file)
        for row in reader:
            # Skip if user already exists to prevent duplicates
            if User.query.filter_by(net_id=row["net_id"]).first():
                continue
            
            # Create new user with all required fields
            db.session.add(User(
                net_id=row["net_id"],
                role=UserRole(row["role"]),
                added_at=datetime.fromisoformat(row["added_at"]),
                active=str_to_bool(row.get("active", "True")),
                needs_password_reset=str_to_bool(row.get("needs_password_reset", "True")),
                password_hash=row.get("password_hash", "")
            ))
        db.session.commit()
        print("✅ Loaded Users")

def load_blocklist():
    """
    Load blocklist data from Blocklist.csv into the database.
    
    Creates blocklist entries with IP addresses, expiration times, and
    associated metadata. Uses composite key check to prevent duplicates.
    """
    with app.app_context(), open(os.path.join(base_path, "Blocklist.csv"), newline='') as file:
        reader = csv.DictReader(file)
        for row in reader:
            # Check for existing entry using composite key (ip_address + added_at)
            exists = Blocklist.query.filter_by(
                ip_address=row["ip_address"], 
                added_at=datetime.fromisoformat(row["added_at"])
            ).first()
            if exists:
                continue
            
            # Create new blocklist entry
            db.session.add(Blocklist(
                ip_address=row["ip_address"],
                created_by=int(row["created_by"]),
                comment=row["comment"],
                added_at=datetime.fromisoformat(row["added_at"]),
                duration=row["duration"],
                blocks_count=int(row["blocks_count"]),
                expires_at=datetime.fromisoformat(row["expires_at"])
            ))
        db.session.commit()
        print("✅ Loaded Blocklist")

def load_safelist():
    """
    Load safelist data from Safelist.csv into the database.
    
    Creates safelist entries for whitelisted IP addresses with proper
    expiration handling and duplicate prevention.
    """
    with app.app_context(), open(os.path.join(base_path, "Safelist.csv"), newline='') as file:
        reader = csv.DictReader(file)
        for row in reader:
            # Skip if IP already exists in safelist
            if Safelist.query.filter_by(ip_address=row["ip_address"]).first():
                continue
            
            # Create new safelist entry with optional expiration
            db.session.add(Safelist(
                ip_address=row["ip_address"],
                created_by=int(row["created_by"]),
                added_at=datetime.fromisoformat(row["added_at"]),
                comment=row["comment"],
                duration=row["duration"],
                expires_at=datetime.fromisoformat(row["expires_at"]) if row["expires_at"] else None
            ))
        db.session.commit()
        print("✅ Loaded Safelist")

def load_historical():
    """
    Load historical data from Historical.csv into the database.
    
    Creates historical records of past blocklist and safelist entries
    that have been cleaned up. Uses composite key check for duplicates.
    """
    with app.app_context(), open(os.path.join(base_path, "Historical.csv"), newline='') as file:
        reader = csv.DictReader(file)
        for row in reader:
            # Check for existing entry using composite key
            exists = Historical.query.filter_by(
                ip_address=row["ip_address"], 
                added_at=datetime.fromisoformat(row["added_at"])
            ).first()
            if exists:
                continue
            
            # Create new historical entry
            db.session.add(Historical(
                ip_address=row["ip_address"],
                created_by=int(row["created_by"]),
                comment=row["comment"],
                added_at=datetime.fromisoformat(row["added_at"]),
                unblocked_at=datetime.fromisoformat(row["unblocked_at"]) if row["unblocked_at"] else None,
                duration=row["duration"],
                blocks_count=int(row["blocks_count"])
            ))
        db.session.commit()
        print("✅ Loaded Historical")

def load_block_history():
    """
    Load block history data from BlockHistory.csv into the database.
    
    Creates detailed audit trail records of individual block/unblock events.
    Uses ID-based duplicate checking since these are unique events.
    """
    with app.app_context(), open(os.path.join(base_path, "BlockHistory.csv"), newline='') as file:
        reader = csv.DictReader(file)
        for row in reader:
            # Skip if entry with this ID already exists
            if BlockHistory.query.filter_by(id=int(row["id"])).first():
                continue
            
            # Create new block history entry
            db.session.add(BlockHistory(
                id=int(row["id"]),
                ip_address=row["ip_address"],
                created_by=int(row["created_by"]),
                comment=row["comment"],
                added_at=datetime.fromisoformat(row["added_at"]),
                unblocked_at=datetime.fromisoformat(row["unblocked_at"]) if row["unblocked_at"] else None
            ))
        db.session.commit()
        print("✅ Loaded BlockHistory")

def load_user_tokens():
    """
    Load user token data from UserTokens.csv into the database.
    
    Creates JWT tokens for API authentication with proper hashing and
    duplicate detection. Handles token preview generation and naming.
    """
    unique_loaded = 0
    duplicates_skipped = 0

    with app.app_context(), open(os.path.join(base_path, "UserTokens.csv"), newline='') as file:
        reader = csv.DictReader(file)
        for row in reader:
            # Use no_autoflush to prevent premature database queries
            with db.session.no_autoflush:
                # Check for existing token to prevent duplicates
                if UserToken.query.filter_by(token=row["token"]).first():
                    duplicates_skipped += 1
                    continue

                # Prepare token data with fallback values
                token_value = row["token"]
                token_obj = UserToken(
                    token=token_value,
                    token_preview=row.get("token_preview") or token_value[-8:],
                    token_name = row.get("token_name") or f"{random.choice(['Backend', 'Mobile', 'CI/CD', 'Monitoring'])} Token {row['user_id']}",
                    user_id=int(row["user_id"]),
                    created_at=datetime.fromisoformat(row["created_at"]),
                    revoked=str_to_bool(row.get("revoked", "false"))
                )
                
                # Handle potential integrity errors gracefully
                try:
                    db.session.add(token_obj)
                    db.session.commit()
                    unique_loaded += 1
                except IntegrityError:
                    db.session.rollback()
                    duplicates_skipped += 1
                    print(f"⚠️ Skipped duplicate token: {row['token']}")

    print(f"✅ Loaded {unique_loaded} new UserTokens")
    print(f"⚠️ Skipped {duplicates_skipped} duplicate tokens")

def load_all():
    """
    Load all data types into the database in the correct order.
    
    Ensures proper loading sequence to maintain referential integrity
    and provides feedback on the loading process.
    """
    load_users()
    load_blocklist()
    load_safelist()
    load_historical()
    load_block_history()
    load_user_tokens()

# Main execution block
if __name__ == "__main__":
    load_all()
