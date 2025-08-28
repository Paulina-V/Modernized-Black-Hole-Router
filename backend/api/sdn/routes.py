"""
SDN (Software-Defined Networking) API Integration

This module provides the interface between the application and the SDN controller.
It handles all communication with the SDN API for blocking and unblocking IP
addresses, including both single and batch operations.

The module includes robust error handling, retry logic, and connection pooling
to ensure reliable communication with the SDN controller.
"""

from datetime import datetime, timezone
import requests
from requests.auth import HTTPBasicAuth
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# Create a session with connection pooling and retry logic for reliability
session = requests.Session()
retry_strategy = Retry(
    total=3,  # Maximum number of retries
    backoff_factor=0.1,  # Exponential backoff between retries
    status_forcelist=[500, 502, 503, 504],  # Retry on these HTTP status codes
)
adapter = HTTPAdapter(max_retries=retry_strategy, pool_connections=10, pool_maxsize=20)
session.mount("http://", adapter)
session.mount("https://", adapter)

# SDN API configuration - uses environment variables with fallback defaults
import os
SDN_API_HOST = os.getenv("SDN_API_HOST", "127.0.0.1:8081")  # Default to local fake SDN controller
SDN_API_USER = os.getenv("SDN_API_USER", "your_username")
SDN_API_PASS = os.getenv("SDN_API_PASS", "your_password")

def sdn_block(cidr_list, expiry_time, remark=None):
    """
    Send block request to SDN controller for one or more IP addresses.
    
    This function communicates with the SDN controller to block IP addresses
    from accessing the network. It supports both single IP and batch operations.
    
    Args:
        cidr_list (str or list): IP address(es) to block in CIDR notation
        expiry_time (datetime): When the block should expire
        remark (str, optional): Reason or description for the block
    
    Returns:
        bool: True if block was successful, False otherwise
    
    Raises:
        ValueError: If cidr_list is not a string or list
    """
    url = f"http://{SDN_API_HOST}/api/v1/block"
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    
    # Prepare payload based on input type
    if isinstance(cidr_list, str):
        payload = cidr_list
    elif isinstance(cidr_list, list):
        payload = {"cidr": cidr_list, "remark": remark} if remark else cidr_list
    else:
        raise ValueError("cidr_list must be a string or list of strings")
    
    # Ensure expiry_time is timezone-aware for accurate timing calculations
    if expiry_time and expiry_time.tzinfo is None:
        expiry_time = expiry_time.replace(tzinfo=timezone.utc)
    
    try:
        # Send POST request to SDN API with authentication and timeout
        response = session.post(
            url, json=payload, headers=headers,
            auth=HTTPBasicAuth(SDN_API_USER, SDN_API_PASS), timeout=10
        )
        response.raise_for_status()
        resp_json = response.json()
        
        # Calculate and log timing information for monitoring
        elapsed = (datetime.now(timezone.utc) - expiry_time).total_seconds()
        print(f"SDN Block API response code: {resp_json.get('code')} (elapsed since expiry: {elapsed:.3f} seconds)")
        
        # Check if the SDN controller returned success (code 0)
        if resp_json.get("code") != 0:
            print(f"SDN block failed with message: {resp_json.get('message')}")
            return False
        
        return True
    
    except Exception as e:
        # Log detailed error information including timing
        elapsed = (datetime.now(timezone.utc) - expiry_time).total_seconds()
        print(f"Exception during SDN block API call (elapsed since expiry: {elapsed:.3f} seconds): {e}")
        return False


def sdn_unblock(cidr_list, expiry_time, remark=None):
    """
    Send unblock request to SDN controller for one or more IP addresses.
    
    This function communicates with the SDN controller to remove IP address
    blocks from the network. It supports both single IP and batch operations.
    
    Args:
        cidr_list (str or list): IP address(es) to unblock in CIDR notation
        expiry_time (datetime): When the original block was set to expire
        remark (str, optional): Reason or description for the unblock
    
    Returns:
        bool: True if unblock was successful, False otherwise
    
    Raises:
        ValueError: If cidr_list is not a string or list
    """
    url = f"http://{SDN_API_HOST}/api/v1/unblock"
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    
    # Prepare payload based on input type
    if isinstance(cidr_list, str):
        payload = cidr_list
    elif isinstance(cidr_list, list):
        payload = {"cidr": cidr_list, "remark": remark} if remark else cidr_list
    else:
        raise ValueError("cidr_list must be a string or list of strings")
    
    try:
        # Send POST request to SDN API with authentication and timeout
        response = session.post(
            url, json=payload, headers=headers,
            auth=HTTPBasicAuth(SDN_API_USER, SDN_API_PASS), timeout=10
        )
        response.raise_for_status()
        resp_json = response.json()
        
        # Calculate and log timing information for monitoring
        elapsed = (datetime.now(timezone.utc) - expiry_time).total_seconds()
        print(f"SDN Unblock API response code: {resp_json.get('code')} (elapsed since expiry: {elapsed:.3f} seconds)")
        
        # Check if the SDN controller returned success (code 0)
        if resp_json.get("code") != 0:
            print(f"SDN unblock failed with message: {resp_json.get('message')}")
            return False
        
        return True
    
    except Exception as e:
        # Log detailed error information with intelligent timing display
        elapsed = (datetime.now(timezone.utc) - expiry_time).total_seconds()
        if elapsed < 0:
            # Future expiry time - block hasn't expired yet
            time_until_expiry = abs(elapsed)
            days_until_expiry = time_until_expiry / (24 * 3600)
            if days_until_expiry > 365:
                print(f"Exception during SDN unblock API call (expires in {days_until_expiry:.0f} days - permanent block): {e}")
            else:
                print(f"Exception during SDN unblock API call (expires in {time_until_expiry:.3f} seconds): {e}")
        else:
            # Past expiry time - block has already expired
            print(f"Exception during SDN unblock API call (expired {elapsed:.3f} seconds ago): {e}")
        return False

def sdn_unblock_batch(ip_addresses, expiry_times, remarks=None):
    """
    Send batch unblock request to SDN controller for multiple IP addresses.
    
    This function efficiently unblocks multiple IP addresses in a single API call,
    reducing network overhead and improving performance for bulk operations.
    
    Args:
        ip_addresses (str or list): IP addresses to unblock in CIDR notation
        expiry_times (datetime or list): Expiry times for the IP addresses
        remarks (list, optional): Individual remarks for each IP address
    
    Returns:
        bool: True if batch unblock was successful, False otherwise
    
    Raises:
        ValueError: If ip_addresses is not a string or list
    """
    url = f"http://{SDN_API_HOST}/api/v1/unblock"
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    
    # Prepare batch payload with support for individual remarks
    if isinstance(ip_addresses, str):
        payload = ip_addresses
    elif isinstance(ip_addresses, list):
        if remarks and len(remarks) == len(ip_addresses):
            # Include individual remarks if provided and matching count
            payload = {"cidr": ip_addresses, "remarks": remarks}
        else:
            # Standard batch payload without individual remarks
            payload = {"cidr": ip_addresses}
    else:
        raise ValueError("ip_addresses must be a string or list of strings")
    
    try:
        # Send POST request with increased timeout for batch operations
        response = session.post(
            url, json=payload, headers=headers,
            auth=HTTPBasicAuth(SDN_API_USER, SDN_API_PASS), timeout=15  # Increased timeout for batch
        )
        response.raise_for_status()
        resp_json = response.json()
        
        # Calculate average elapsed time for the batch
        if isinstance(expiry_times, list):
            avg_elapsed = sum((datetime.now(timezone.utc) - exp).total_seconds() for exp in expiry_times) / len(expiry_times)
        else:
            avg_elapsed = (datetime.now(timezone.utc) - expiry_times).total_seconds()
            
        # Log timing information with intelligent formatting
        if avg_elapsed < 0:
            # Future expiry time - blocks haven't expired yet
            avg_time_until_expiry = abs(avg_elapsed)
            avg_days_until_expiry = avg_time_until_expiry / (24 * 3600)
            if avg_days_until_expiry > 365:
                print(f"SDN Batch Unblock API response code: {resp_json.get('code')} (avg expires in {avg_days_until_expiry:.3f} days - permanent blocks)")
            else:
                print(f"SDN Batch Unblock API response code: {resp_json.get('code')} (avg expires in {avg_time_until_expiry:.3f} seconds)")
        else:
            # Past expiry time - blocks have already expired
            print(f"SDN Batch Unblock API response code: {resp_json.get('code')} (avg expired {avg_elapsed:.3f} seconds ago)")
        
        # Check if the SDN controller returned success (code 0)
        if resp_json.get("code") != 0:
            print(f"SDN batch unblock failed with message: {resp_json.get('message')}")
            return False
        
        return True
    
    except Exception as e:
        # Log any exceptions during batch unblock operation
        print(f"Exception during SDN batch unblock API call: {e}")
        return False