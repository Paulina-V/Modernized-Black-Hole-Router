import sys
import os
import time
import logging
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from typing import List, Tuple
from init_db import db
from models import Blocklist, Safelist, Historical, User, UserRole, BlockHistory
from api.sdn.routes import sdn_unblock, sdn_unblock_batch

# Add project root to path for absolute imports
sys.path.append(os.path.abspath(os.path.dirname(__file__)))

# Create logs directory in project root if it doesn't exist
logs_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs")
os.makedirs(logs_dir, exist_ok=True)

# Configure logging with timestamps (file only, no terminal output)
# This prevents log spam in the terminal while maintaining detailed file logs
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join(logs_dir, 'sdn_perf.log'))    # Log to file only
    ]
)

# Configuration constants
BATCH_SIZE = 500  # Batch size for database operations to prevent memory issues
# Timing is now handled by the scheduler in app.py
# Unblock job runs every 1 second, cleanup job runs daily at 2 AM

def process_expired_ips():
    """
    Process IP addresses that have expired and need to be unblocked.
    
    This function queries the database for blocklist entries that have expired
    but haven't been sent to the SDN controller yet. It processes them in
    batches and sends unblock requests to the SDN API.
    
    The function is designed to be called frequently (every second) by the
    scheduler, so it processes entries in small batches to avoid overwhelming
    the system.
    """
    # Get current UTC time for comparison
    now = datetime.now(timezone.utc)
    
    # Query for expired IPs that haven't been sent to SDN yet
    # Limit to 500 entries to prevent memory issues
    expired_ips = Blocklist.query.filter(
        Blocklist.expires_at <= now,
        Blocklist.sdn_sent == False  # Only process those that have SDN sent
    ).limit(500).all()  # Increased batch size

    # If no expired IPs found, exit early
    if not expired_ips:
        return

    # Process in batches of 50 for SDN API to avoid overwhelming the controller
    batch_size = 50
    for i in range(0, len(expired_ips), batch_size):
        batch = expired_ips[i:i + batch_size]
        
        # Prepare batch data for SDN API call
        ip_addresses = [ip.ip_address for ip in batch]
        expiry_times = [ip.expires_at for ip in batch]
        remarks = [ip.comment for ip in batch]
        
        # Send batch SDN call to unblock the IPs
        success = sdn_unblock_batch(ip_addresses, expiry_times, remarks)
        
        if success:
            # Mark all entries as sent in a single transaction for efficiency
            for ip in batch:
                ip.sdn_sent = True
            db.session.commit()
            logging.info(f"Successfully processed batch of {len(batch)} expired IPs")
        else:
            # Log failure but don't mark as sent - will retry next cycle
            logging.error(f"Failed to process batch of {len(batch)} expired IPs")
            db.session.rollback()

def cleanup_expired_ips(expiration_days=90):
    """
    Clean up old expired entries by moving them to the historical table.
    
    This function removes blocklist and safelist entries that have been
    expired for more than the specified number of days. Instead of deleting
    them permanently, it moves them to the historical table for audit purposes.
    
    Args:
        expiration_days (int): Number of days after expiration to wait before cleanup
                              Default is 90 days
    
    Returns:
        int: Total number of entries moved to historical table
    """
    try:
        # Calculate cutoff date for cleanup
        now = datetime.now(timezone.utc)
        cutoff_date = now - timedelta(days=expiration_days)
        total_moved = 0

        # Process entries in batches to avoid memory issues
        while True:
            # Get expired blocklist entries older than cutoff date
            expired_blocks = Blocklist.query.filter(
                Blocklist.expires_at <= cutoff_date
            ).limit(BATCH_SIZE).all()
            
            # Get expired safelist entries older than cutoff date
            expired_safelist = Safelist.query.filter(
                Safelist.expires_at <= cutoff_date
            ).limit(BATCH_SIZE).all()

            # If no more entries to process, break out of the loop
            if not expired_blocks and not expired_safelist:
                break

            # Process expired blocklist entries
            for entry in expired_blocks:
                # Create historical record with all original data
                hist = Historical()
                hist.ip_address = entry.ip_address
                hist.created_by = entry.created_by
                hist.comment = entry.comment
                hist.added_at = entry.added_at
                hist.duration = entry.duration
                hist.blocks_count = entry.blocks_count
                hist.unblocked_at = now
                
                # Add to session and mark for deletion
                db.session.add(hist)
                db.session.delete(entry)
                total_moved += 1

            # Process expired safelist entries
            for entry in expired_safelist:
                # Create historical record with all original data
                hist = Historical()
                hist.ip_address = entry.ip_address
                hist.created_by = entry.created_by
                hist.comment = entry.comment
                hist.added_at = entry.added_at
                hist.duration = entry.duration
                hist.blocks_count = None  # Safelist entries don't have block counts
                hist.unblocked_at = now
                
                # Add to session and mark for deletion
                db.session.add(hist)
                db.session.delete(entry)
                total_moved += 1

            # Commit the batch of changes
            db.session.commit()
            logging.info(f"Moved batch of {len(expired_blocks) + len(expired_safelist)} entries to Historical")

        # Log final cleanup results
        logging.info(f"Cleanup complete; total moved: {total_moved}")
        return total_moved

    except Exception as e:
        # Log any errors that occur during cleanup
        logging.error(f"Error during cleanup: {str(e)}")
        db.session.rollback()
        return 0
    finally:
        # Always close the database session
        db.session.close()