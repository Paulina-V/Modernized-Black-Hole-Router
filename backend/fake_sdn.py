"""
Fake SDN Controller for Testing

This module provides a mock SDN (Software-Defined Networking) controller
for testing purposes. It simulates the API endpoints that a real SDN
controller would provide, allowing the main application to be tested
without requiring a physical SDN infrastructure.

The fake controller implements the same API interface as a real SDN
controller, including block, unblock, and policy query endpoints.
"""

from flask import Flask, request, jsonify

# Create Flask app for the fake SDN controller
app = Flask(__name__)

# In-memory storage for blocked entries (for demonstration purposes)
# In a real implementation, this would be persistent storage
blocked_entries = []

@app.route('/api/v1/block', methods=['POST'])
def block():
    """
    Mock endpoint for blocking IP addresses.
    
    This endpoint simulates the SDN controller's block functionality.
    It accepts a POST request with IP address information and logs
    the block request for testing purposes.
    
    Expected request format:
    {
        "cidr": "192.168.1.1/32",
        "remark": "Block reason"
    }
    
    Returns:
        JSON response with success code 0 (matching SDN API spec)
    """
    data = request.get_json()
    print("Received block request:")
    print(f"Headers:\n{request.headers}")
    print(f"Body:\n{request.get_json()}")
    
    # Store the blocked entry for tracking
    blocked_entries.append(data)
    print(f"Blocked entry: {data}")

    # Return success code 0 for OK per SDN API spec
    return jsonify({"code": 0, "message": "Ok"})

@app.route('/api/v1/unblock', methods=['POST'])
def unblock():
    """
    Mock endpoint for unblocking IP addresses.
    
    This endpoint simulates the SDN controller's unblock functionality.
    It accepts both single IP and batch unblock requests and logs
    the unblock operation for testing purposes.
    
    Expected request format:
    Single: {"cidr": "192.168.1.1/32", "remark": "Unblock reason"}
    Batch: {"cidr": ["192.168.1.1/32", "192.168.1.2/32"], "remark": "Batch unblock"}
    
    Returns:
        JSON response with success code 0 (matching SDN API spec)
    """
    data = request.get_json()
    print("Received unblock request:")
    print(f"Headers:\n{request.headers}")
    print(f"Body:\n{request.get_json()}")
    
    # Note: In a real implementation, we would remove entries from blocked_entries
    # For testing purposes, we just log the request
    #if data in blocked_entries:
    #    blocked_entries.remove({request.headers: data})
    #    print(f"Unblocked entry: {data}")
    #return jsonify({"code": 0, "message": "Ok"})

    # Handle both single and batch requests
    if isinstance(data, dict) and 'cidr' in data:
        if isinstance(data['cidr'], list):
            print(f"Processing batch unblock for {len(data['cidr'])} IPs")
        else:
            print(f"Processing single unblock for {data['cidr']}")
    
    return jsonify({"code": 0, "message": "Ok"})


@app.route('/api/v1/policies', methods=['GET'])
def policies():
    """
    Mock endpoint for querying current policies.
    
    This endpoint returns all currently blocked entries for testing
    and verification purposes. In a real SDN controller, this would
    return the actual network policies.
    
    Returns:
        JSON response containing all blocked entries
    """
    print("Received policies query")
    return jsonify(blocked_entries)

# Main execution block
if __name__ == '__main__':
    # Run the fake SDN controller on port 8081
    # This port should be different from the main application port
    print("Starting fake SDN controller on port 8081...")
    print("This controller simulates SDN API endpoints for testing.")
    app.run(host='0.0.0.0', port=8081, debug=True)