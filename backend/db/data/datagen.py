"""
Data Generation Script

This script generates realistic test data for the application including:
- Users with different roles and authentication credentials
- Blocklist entries with IP addresses and expiration times
- Safelist entries for whitelisted IP addresses
- Historical records of past blocks and safelist entries
- Block history for audit trail purposes
- User tokens for API authentication

The generated data is saved to CSV files and can be loaded into the database
for testing and demonstration purposes.
"""

import ipaddress
from faker import Faker
import csv
from random import choice, randint
from datetime import datetime, timedelta as dt, timezone
import random
import string
import sys, os
import jwt
import hashlib
import uuid

# Add project root to path for absolute imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))
from models import UserRole
from config import Config
from werkzeug.security import generate_password_hash
from zoneinfo import ZoneInfo

# Initialize Faker for generating realistic fake data
fake = Faker()

def generate_net_id():
    """
    Generate a random network ID for users.
    
    Creates a combination of letters and digits that mimics
    typical university or organization network IDs.
    
    Returns:
        str: Random network ID (e.g., 'ab123', 'xyz45')
    """
    letters = ''.join(random.choices(string.ascii_lowercase, k=random.randint(2, 3)))
    digits = ''.join(random.choices(string.digits, k=random.randint(2, 3)))
    return letters + digits

def generate_users(n):
    """
    Generate fake user data including special users 'Apiary' and 'Splunk'.
    
    Creates a list of user dictionaries with realistic data including
    network IDs, roles, authentication tokens, and password hashes.
    Always includes 'Apiary' and 'Splunk' as special users.
    
    Args:
        n (int): Total number of users to generate
    
    Returns:
        list: List of user dictionaries with all required fields
    """
    users = []

    # Add Apiary and Splunk explicitly as special users
    special_users = ["Apiary", "Splunk"]
    for i, name in enumerate(special_users):
        users.append({
            "user_id": i + 1,
            "net_id": name,
            "role": choice([r.value for r in UserRole]),
            "added_at": fake.date_time_this_year().isoformat(),
            "active": True, 
            "needs_password_reset": True,
            "password_hash": generate_password_hash("abc") 
        })

    # Generate remaining users with random network IDs
    for i in range(n - len(special_users)):
        users.append({
            "user_id": i + 3,
            "net_id": generate_net_id(),
            "role": choice([r.value for r in UserRole]),
            "added_at": fake.date_time_this_year().isoformat(),
            "active": True, 
            "needs_password_reset": True,
            "password_hash": generate_password_hash("abc") 
        })
    return users

def generate_blocklist(n, user_ids, apiary_id, splunk_id):
    """
    Generate fake blocklist entries with weighted user distribution.
    
    Creates blocklist entries with sequential IP addresses and realistic
    expiration times. Favors 'Apiary' and 'Splunk' users for more realistic
    data distribution.
    
    Args:
        n (int): Number of blocklist entries to generate
        user_ids (list): List of available user IDs
        apiary_id (int): User ID for Apiary user
        splunk_id (int): User ID for Splunk user
    
    Returns:
        list: List of blocklist entry dictionaries
    """
    blocklist = []
    # Create weighted user list favoring Apiary and Splunk
    weighted_users = (
        [apiary_id] * 6 +  # Apiary appears 6x more often
        [splunk_id] * 6 +  # Splunk appears 6x more often
        user_ids * 1       # Other users appear normally
    )

    # Generate sequential IP addresses starting from 1.1.1.1
    ip_int = int(ipaddress.IPv4Address("1.1.1.1"))
    now = datetime.now(timezone.utc)
    per_minute = 200  # 200 entries per minute for realistic distribution
    interval_seconds = 60 / per_minute  # 1.2 seconds between expirations

    for i in range(n):
        # Calculate expiration and addition times
        expires = now + dt(seconds=i * interval_seconds)
        added = expires - dt(hours=1)  # Added 1 hour before expiration
        ip_str = str(ipaddress.IPv4Address(ip_int + i))
        
        blocklist.append({
            "ip_address": ip_str,
            "created_by": weighted_users[i % len(weighted_users)],
            "comment": ["honeypot", "vpn brute forcing"][i % 2],  # Alternate comments
            "added_at": added.isoformat(),
            "duration": "1 hour",
            "blocks_count": 1 + (i % 200),  # Varying block counts
            "expires_at": expires.isoformat()
        })

    return blocklist

def generate_safelist(n, user_ids):
    """
    Generate fake safelist entries with random IP addresses and durations.
    
    Creates safelist entries with both IPv4 and IPv6 addresses and
    realistic duration times ranging from minutes to hours.
    
    Args:
        n (int): Number of safelist entries to generate
        user_ids (list): List of available user IDs
    
    Returns:
        list: List of safelist entry dictionaries
    """
    safelist = []
    for _ in range(n):
        added = fake.date_time_this_year()
        total_minutes = randint(30, 720)  # 30 minutes to 12 hours
        hours = total_minutes // 60
        minutes = total_minutes % 60
        duration_str = f"{hours} hours {minutes} minutes" if hours > 0 else f"{minutes} minutes"

        safelist.append({
            "ip_address": fake.ipv4() if choice([True, False]) else fake.ipv6(),
            "created_by": choice(user_ids),
            "added_at": added.isoformat(),
            "comment": fake.text(max_nb_chars=50),
            "duration": duration_str,
            "expires_at": (added + dt(minutes=total_minutes)).isoformat()
        })
    return safelist

def generate_historical(n, user_ids):
    """
    Generate fake historical entries for past blocklist and safelist records.
    
    Creates historical records that represent entries that have been
    cleaned up and moved to the historical table for audit purposes.
    
    Args:
        n (int): Number of historical entries to generate
        user_ids (list): List of available user IDs
    
    Returns:
        list: List of historical entry dictionaries
    """
    historical = []
    for _ in range(n):
        added = fake.date_time_this_year()
        unblock_delay = randint(10, 1440)  # 10 minutes to 24 hours
        unblocked_at = added + dt(minutes=unblock_delay)
        duration_str = f"{unblock_delay // 60} hours {unblock_delay % 60} minutes"

        historical.append({
            "ip_address": fake.ipv4() if choice([True, False]) else fake.ipv6(),
            "created_by": choice(user_ids),
            "comment": fake.sentence(),
            "added_at": added.isoformat(),
            "unblocked_at": unblocked_at.isoformat(),
            "duration": duration_str,
            "blocks_count": randint(1, 100)
        })
    return historical

def generate_block_history(n, user_ids):
    """
    Generate fake block history entries for detailed audit trails.
    
    Creates individual block/unblock events that provide a complete
    audit trail of all network access control actions.
    
    Args:
        n (int): Number of block history entries to generate
        user_ids (list): List of available user IDs
    
    Returns:
        list: List of block history entry dictionaries
    """
    block_history = []
    for i in range(n):
        added = fake.date_time_this_year()
        unblocked_at = added + dt(minutes=randint(5, 1440))
        block_history.append({
            "id": str(i + 1),
            "ip_address": fake.ipv4() if choice([True, False]) else fake.ipv6(),
            "created_by": choice(user_ids),
            "comment": fake.sentence(),
            "added_at": added.isoformat(),
            "unblocked_at": unblocked_at.isoformat()
        })
    return block_history

def generate_user_tokens(n, user_ids):
    """
    Generate fake user tokens for API authentication.
    
    Creates JWT tokens with proper hashing and preview generation
    for realistic API token management testing.
    
    Args:
        n (int): Number of user tokens to generate
        user_ids (list): List of available user IDs
    
    Returns:
        list: List of user token dictionaries
    """
    tokens = []

    for i in range(n):
        user_id = choice(user_ids)

        # Generate raw JWT token with realistic payload
        payload = {
            "sub": str(user_id),
            "role": choice([r.value for r in UserRole]),
            "iat": int(datetime.now(timezone.utc).timestamp()),  # Issued at timestamp
            "jti": str(uuid.uuid4()),  # JWT ID for uniqueness
            "noise": fake.sha256()[:12]  # Additional noise for realism
        }

        # Encode JWT token using application configuration
        raw_token = jwt.encode(payload, Config.JWT_SECRET, algorithm=Config.JWT_ALGORITHM)
        if isinstance(raw_token, bytes):
            raw_token = raw_token.decode("utf-8")

        # Hash token for secure storage and create preview
        hashed_token = hashlib.sha256(raw_token.encode()).hexdigest()
        preview = raw_token[-8:]  # Last 8 characters for display

        # Generate creation timestamp
        created_at = fake.date_time_this_year().isoformat()

        tokens.append({
            "token": hashed_token,
            "token_preview": preview,
            "user_id": user_id,
            "created_at": created_at,
            "revoked": choice([True, False])  # Some tokens are revoked
        })

    return tokens

# Define data directory relative to this script
DATA_DIR = os.path.dirname(os.path.abspath(__file__))

def write_csv(filename, fieldnames, rows):
    """
    Write data to CSV file in the data directory.
    
    Args:
        filename (str): Name of the CSV file to create
        fieldnames (list): List of column headers
        rows (list): List of dictionaries containing row data
    """
    filepath = os.path.join(DATA_DIR, filename)  # Always write inside db/data/
    with open(filepath, mode="w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


# Main function
def main():
    users = generate_users(10)
    write_csv("Users.csv", ["user_id", "net_id", "role", "added_at", "active", "needs_password_reset", "password_hash"], users)

    user_ids = [user["user_id"] for user in users]
    net_id = {user["net_id"]: user["user_id"] for user in users}
    apiary_id = net_id.get("Apiary")
    splunk_id = net_id.get("Splunk")

    blocklist = generate_blocklist(242072, user_ids, apiary_id, splunk_id)
    write_csv("Blocklist.csv", ["ip_address", "created_by", "comment", "added_at", "duration", "blocks_count", "expires_at"], blocklist)

    safelist = generate_safelist(30201, user_ids)
    write_csv("Safelist.csv", ["ip_address", "created_by", "added_at", "comment", "duration", "expires_at"], safelist)

    historical = generate_historical(1, user_ids)
    write_csv("Historical.csv", ["ip_address", "created_by", "comment", "added_at", "unblocked_at", "duration", "blocks_count"], historical)

    block_history = generate_block_history(1, user_ids)
    write_csv("BlockHistory.csv", ["id", "ip_address", "created_by", "comment", "added_at", "unblocked_at"], block_history)

    user_tokens = generate_user_tokens(40, user_ids)
    write_csv("UserTokens.csv", ["token", "token_preview", "user_id", "created_at", "revoked"], user_tokens)

# Entry point
if __name__ == "__main__":
    main()
