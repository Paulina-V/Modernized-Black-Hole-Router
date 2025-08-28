"""
Audit Logging System

This module provides comprehensive audit logging functionality for the application.
It tracks all user actions, system events, and security-related activities with
detailed context information for compliance and security monitoring.

The audit logger creates structured JSON logs with user information, request context,
IP analysis, and detailed event data for complete audit trails.
"""

import logging
import json
import ipaddress
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from flask import request, session

class AuditLogger:
    """
    Comprehensive audit logging system for tracking user actions and system events.
    
    This class provides methods for logging various types of events including:
    - CRUD operations on blocklist and safelist entries
    - User authentication and authorization events
    - Token management operations
    - System errors and access violations
    - CSV upload operations
    
    All logs are stored in JSON format with detailed context information.
    """
    
    def __init__(self, app=None):
        """
        Initialize the audit logger.
        
        Args:
            app: Flask application instance (optional)
        """
        self.app = app
        if app:
            self.init_app(app)
    
    def init_app(self, app):
        """
        Initialize the audit logger with a Flask application.
        
        Sets up rotating file handlers, formatters, and stores a reference
        to the logger in the Flask app for easy access.
        
        Args:
            app: Flask application instance
        """
        # Create logs directory in project root if it doesn't exist
        import os
        logs_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "logs")
        os.makedirs(logs_dir, exist_ok=True)
        
        # Set up audit log file with rotation to prevent disk space issues
        audit_handler = RotatingFileHandler(
            os.path.join(logs_dir, "audit.log"), 
            maxBytes=20_000_000,  # 20MB per file
            backupCount=10        # Keep 10 backup files
        )
        
        # Configure log format with timestamps
        audit_formatter = logging.Formatter(
            '%(asctime)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        audit_handler.setFormatter(audit_formatter)
        
        # Create dedicated audit logger (file only, no terminal output)
        self.logger = logging.getLogger('audit')
        self.logger.addHandler(audit_handler)
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False  # Prevent terminal output
        
        # Store reference in app for easy access
        app.audit_logger = self
    
    def _get_enhanced_user_info(self):
        """
        Get comprehensive user information for logging.
        
        Extracts user details from session or request headers, including
        user ID, username, role, IP address, user agent, and session ID.
        
        Returns:
            dict: Dictionary containing user information with fallback values
        """
        try:
            user_id = session.get('user_id') or request.headers.get('X-User-ID')
            username = session.get('username') or 'unknown'
            user_role = session.get('role') or 'unknown'
            ip_address = request.headers.get('X-Forwarded-For', request.remote_addr)
            user_agent = request.user_agent.string if request.user_agent else '-'
            return {
                'user_id': user_id,
                'username': username,
                'user_role': user_role,
                'ip_address': ip_address,
                'user_agent': user_agent,
                'session_id': session.get('session_id', 'unknown')
            }
        except:
            # Return fallback values if any error occurs
            return {
                'user_id': None, 
                'username': 'unknown',
                'user_role': 'unknown',
                'ip_address': '-', 
                'user_agent': '-',
                'session_id': 'unknown'
            }
    
    def _get_request_context(self):
        """
        Get request method and endpoint context.
        
        Extracts information about the current HTTP request including
        method, endpoint, URL, and path for audit context.
        
        Returns:
            dict: Dictionary containing request context with fallback values
        """
        try:
            return {
                'request_method': request.method,
                'request_endpoint': request.endpoint,
                'request_url': request.url,
                'request_path': request.path
            }
        except:
            # Return fallback values if any error occurs
            return {
                'request_method': 'unknown',
                'request_endpoint': 'unknown', 
                'request_url': 'unknown',
                'request_path': 'unknown'
            }
    
    def _analyze_ip_details(self, ip_address):
        """
        Analyze IP address to determine type and scope.
        
        Determines whether an IP address is a single IP or subnet,
        its version (IPv4/IPv6), and the number of addresses affected.
        
        Args:
            ip_address (str): IP address or subnet to analyze
        
        Returns:
            dict: Dictionary containing IP analysis results
        """
        try:
            network = ipaddress.ip_network(ip_address, strict=False)
            return {
                'ip_type': 'single' if network.num_addresses == 1 else 'subnet',
                'ip_version': f'ipv{network.version}',
                'subnet_size': network.num_addresses  # Number of IP addresses affected
            }
        except:
            # Return fallback values if IP analysis fails
            return {
                'ip_type': 'unknown',
                'ip_version': 'unknown',
                'subnet_size': 1
            }
    
    def _get_time_details(self, time_added=None, expires_at=None, duration_hours=None, timezone_name='America/New_York'):
        """
        Get comprehensive time information with descriptive field names.
        
        Creates detailed time context including timezone information,
        start/end times, duration, and whether an entry is permanent.
        
        Args:
            time_added: When the entry was created
            expires_at: When the entry expires
            duration_hours: Duration in hours
            timezone_name: Timezone name for context
        
        Returns:
            dict: Dictionary containing time details
        """
        details = {
            'timezone_used': timezone_name,
            'audit_logged_at': datetime.now(timezone.utc).isoformat()
        }
        
        if time_added:
            details['entry_start_time'] = time_added.isoformat() if hasattr(time_added, 'isoformat') else str(time_added)
        
        if expires_at:
            details['entry_end_time'] = expires_at.isoformat() if hasattr(expires_at, 'isoformat') else str(expires_at)
        
        if duration_hours is not None:
            details['duration_hours'] = duration_hours
            details['is_forever_entry'] = duration_hours >= (90 * 365 * 24)  # 90 years = permanent
        
        return details
    
    def _log_enhanced_event(self, level, action, details=None, table=None, record_id=None, **kwargs):
        """
        Enhanced internal method to log audit events with comprehensive context.
        
        Creates structured JSON logs with user information, request context,
        and detailed event data for complete audit trails.
        
        Args:
            level: Logging level (INFO, WARNING, ERROR, etc.)
            action: Action being logged (e.g., 'BLOCKLIST_CREATE')
            details: Dictionary of event-specific details
            table: Database table affected
            record_id: ID of the affected record
            **kwargs: Additional context information
        """
        user_info = self._get_enhanced_user_info()
        request_context = self._get_request_context()
        
        # Build comprehensive log data structure
        log_data = {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'action': action,
            'table': table,
            'record_id': record_id,
            
            # User context
            'user': user_info,
            
            # Request context
            'request': request_context,
            
            # Event details
            'details': details or {},
            
            # Any additional context
            **kwargs
        }
        
        # Convert to JSON and log
        log_message = json.dumps(log_data, separators=(',', ':'))
        self.logger.log(level, log_message)
    
    # Enhanced CRUD Operations - Blocklist
    def log_blocklist_create(self, ip_address, duration_hours, comment, record_id, method_context=None, time_added=None, expires_at=None):
        """
        Log blocklist entry creation with comprehensive details.
        
        Args:
            ip_address: IP address being blocked
            duration_hours: Duration of the block in hours
            comment: Reason for blocking
            record_id: Database ID of the created record
            method_context: How the block was created (e.g., 'block_forever', 'date', 'duration')
            time_added: When the block was created
            expires_at: When the block expires
        """
        ip_details = self._analyze_ip_details(ip_address)
        time_details = self._get_time_details(time_added, expires_at, duration_hours)
        
        self._log_enhanced_event(
            logging.INFO, 
            'BLOCKLIST_CREATE',
            {
                'ip_address': ip_address,                                    # The IP address being blocked
                'comment': comment,                                         # Reason for blocking
                'method_used': method_context or 'unknown',                 # How it was created (block_forever/date/duration)
                **ip_details,                                               # IP analysis (single/subnet, version, size)
                **time_details                                              # Time details (start, end, duration, category)
            },
            table='blocklist',
            record_id=record_id
        )
    
    def log_blocklist_update(self, record_id, ip_address, old_values, new_values, method_context=None):
        """
        Log blocklist entry updates with before/after comparison.
        
        Args:
            record_id: Database ID of the updated record
            ip_address: IP address being updated
            old_values: Previous state before update
            new_values: New state after update
            method_context: How the update was made
        """
        ip_details = self._analyze_ip_details(ip_address)
        
        # Calculate duration changes
        old_duration = old_values.get('duration_hours', 0)
        new_duration = new_values.get('duration_hours', 0)
        duration_change = new_duration - old_duration
        
        time_details = self._get_time_details(
            duration_hours=new_duration,
            expires_at=new_values.get('expires_at')
        )
        
        self._log_enhanced_event(
            logging.INFO, 
            'BLOCKLIST_UPDATE',
            {
                'ip_address': ip_address,                                    # The IP being updated
                'method_used': method_context or 'unknown',                 # How the update was made (time/duration/block_forever)
                'old_values': old_values,                                   # Previous state before update
                'new_values': new_values,                                   # New state after update
                'duration_change_hours': duration_change,                   # How many hours added/removed (+ or -)
                **ip_details,                                               # IP type analysis (single/subnet, size, etc.)
                **time_details                                              # Time information (start, end, duration, category)
            },
            table='blocklist',
            record_id=record_id
        )
    
    def log_blocklist_delete(self, count=None, ip_addresses=None, record_id=None, duration_hours=None):
        """
        Log blocklist entry deletions with detailed analysis.
        
        Args:
            count: Number of entries deleted
            ip_addresses: List of IP addresses deleted
            record_id: Database ID of deleted record (for single deletions)
            duration_hours: Duration of the deleted entries
        """
        if count and ip_addresses:  # Multiple deletions
            # Analyze IP types in operation
            single_ips = 0
            subnets = 0
            total_ip_addresses = 0
            
            for ip in ip_addresses[:10]:  # Analyze first 10 for performance
                details = self._analyze_ip_details(ip)
                if details['ip_type'] == 'single':
                    single_ips += 1
                else:
                    subnets += 1
                total_ip_addresses += details['subnet_size']
            
            self._log_enhanced_event(
                logging.INFO, 
                'BLOCKLIST_DELETE',
                {
                    'entries_deleted': count,                                   # Number of database entries removed
                    'sample_ip_addresses': ip_addresses[:5],                    # First 5 IPs for reference
                    'operation_scope': {
                        'single_ips': single_ips,                              # Count of individual IP addresses
                        'subnets': subnets,                                    # Count of subnet ranges
                        'total_ip_addresses_affected': total_ip_addresses      # Total IP addresses affected (subnets expanded)
                    }
                },
                table='blocklist'
            )
        else:  # Single deletion
            ip_details = self._analyze_ip_details(ip_addresses[0] if ip_addresses else 'unknown')
            time_details = self._get_time_details(duration_hours=duration_hours)
            
            self._log_enhanced_event(
                logging.INFO, 
                'BLOCKLIST_DELETE',
                {
                    'ip_address': ip_addresses[0] if ip_addresses else 'unknown',
                    **ip_details,
                    **time_details
                },
                table='blocklist',
                record_id=record_id
            )
    
    def log_blocklist_csv_upload(self, added_count, updated_count, error_count, filename=None, processing_time=None):
        self._log_enhanced_event(
            logging.INFO, 
            'BLOCKLIST_CSV_UPLOAD',
            {
                'filename': filename or 'unknown',                         # Name of uploaded CSV file
                'batch_results': {
                    'entries_added': added_count,                          # New blocklist entries created
                    'entries_updated': updated_count,                      # Existing entries modified
                    'entries_failed': error_count,                         # Entries that failed validation/processing
                    'total_entries_processed': added_count + updated_count + error_count,  # Total CSV rows processed
                    'success_rate_percent': (added_count + updated_count) / max(1, added_count + updated_count + error_count) * 100  # Percentage successful
                },
                'processing_time_seconds': processing_time,                # How long the upload took
                'batch_analysis': {
                    'has_errors': error_count > 0                          # Were there any processing failures?
                }
            },
            table='blocklist'
        )
    
    # Enhanced CRUD Operations - Safelist
    def log_safelist_create(self, ip_address, duration_hours, comment, record_id, method_context=None, time_added=None, expires_at=None):
        ip_details = self._analyze_ip_details(ip_address)
        time_details = self._get_time_details(time_added, expires_at, duration_hours)
        
        self._log_enhanced_event(
            logging.INFO, 
            'SAFELIST_CREATE',
            {
                'ip_address': ip_address,                                    # The IP address being safelisted
                'comment': comment,                                         # Reason for safelisting
                'method_used': method_context or 'unknown',                 # How it was created (block_forever/date/duration)
                **ip_details,                                               # IP analysis (single/subnet, version, size)
                **time_details                                              # Time details (start, end, duration, category)
            },
            table='safelist',
            record_id=record_id
        )
    
    def log_safelist_update(self, record_id, ip_address, old_values, new_values, method_context=None):
        ip_details = self._analyze_ip_details(ip_address)
        
        # Calculate duration changes
        old_duration = old_values.get('duration_hours', 0)
        new_duration = new_values.get('duration_hours', 0)
        duration_change = new_duration - old_duration
        
        time_details = self._get_time_details(
            duration_hours=new_duration,
            expires_at=new_values.get('expires_at')
        )
        
        self._log_enhanced_event(
            logging.INFO, 
            'SAFELIST_UPDATE',
            {
                'ip_address': ip_address,                                    # The IP being updated
                'method_used': method_context or 'unknown',                 # How the update was made (manual_update/date/duration)
                'old_values': old_values,                                   # Previous state before update
                'new_values': new_values,                                   # New state after update
                'duration_change_hours': duration_change,                   # How many hours added/removed (+ or -)
                **ip_details,                                               # IP type analysis (single/subnet, size, etc.)
                **time_details                                              # Time information (start, end, duration, category)
            },
            table='safelist',
            record_id=record_id
        )
    
    def log_safelist_delete(self, count=None, ip_addresses=None, record_id=None, duration_hours=None):
        if count and ip_addresses:  # Multiple deletions
            # Analyze IP types in operation
            single_ips = 0
            subnets = 0
            total_ip_addresses = 0
            
            for ip in ip_addresses[:10]:  # Analyze first 10 for performance
                details = self._analyze_ip_details(ip)
                if details['ip_type'] == 'single':
                    single_ips += 1
                else:
                    subnets += 1
                total_ip_addresses += details['subnet_size']
            
            self._log_enhanced_event(
                logging.INFO, 
                'SAFELIST_DELETE',
                {
                    'entries_deleted': count,                                   # Number of database entries removed
                    'sample_ip_addresses': ip_addresses[:5],                    # First 5 IPs for reference
                    'operation_scope': {
                        'single_ips': single_ips,                              # Count of individual IP addresses
                        'subnets': subnets,                                    # Count of subnet ranges
                        'total_ip_addresses_affected': total_ip_addresses      # Total IP addresses affected (subnets expanded)
                    }
                },
                table='safelist'
            )
        else:  # Single deletion
            ip_details = self._analyze_ip_details(ip_addresses[0] if ip_addresses else 'unknown')
            time_details = self._get_time_details(duration_hours=duration_hours)
            
            self._log_enhanced_event(
                logging.INFO, 
                'SAFELIST_DELETE',
                {
                    'ip_address': ip_addresses[0] if ip_addresses else 'unknown',
                    **ip_details,
                    **time_details
                },
                table='safelist',
                record_id=record_id
            )
    
    def log_safelist_csv_upload(self, added_count, updated_count, error_count, filename=None, processing_time=None):
        self._log_enhanced_event(
            logging.INFO, 
            'SAFELIST_CSV_UPLOAD',
            {
                'filename': filename or 'unknown',                         # Name of uploaded CSV file
                'batch_results': {
                    'entries_added': added_count,                          # New safelist entries created
                    'entries_updated': updated_count,                      # Existing entries modified
                    'entries_failed': error_count,                         # Entries that failed validation/processing
                    'total_entries_processed': added_count + updated_count + error_count,  # Total CSV rows processed
                    'success_rate_percent': (added_count + updated_count) / max(1, added_count + updated_count + error_count) * 100  # Percentage successful
                },
                'processing_time_seconds': processing_time,                # How long the upload took
                'batch_analysis': {
                    'has_errors': error_count > 0                          # Were there any processing failures?
                }
            },
            table='safelist'
        )
    
    # Enhanced Authentication Events
    def log_login_success(self, username, user_id, user_role=None):
        self._log_enhanced_event(
            logging.INFO, 
            'LOGIN_SUCCESS',
            {
                'username': username, 
                'authenticated_user_id': user_id,
                'authenticated_user_role': user_role or 'unknown'
            }
        )
    
    def log_login_failure(self, username, reason='invalid_credentials', user_role=None):
        self._log_enhanced_event(
            logging.WARNING, 
            'LOGIN_FAILED',
            {
                'username': username, 
                'reason': reason,
                'attempted_role': user_role or 'unknown'
            }
        )
    
    def log_logout(self, user_id):
        self._log_enhanced_event(
            logging.INFO, 
            'LOGOUT',
            {
                'logged_out_user_id': user_id
            }
        )
    
    def log_access_denied(self, resource, required_permission, user_role=None):
        self._log_enhanced_event(
            logging.WARNING, 
            'ACCESS_DENIED',
            {
                'resource': resource, 
                'required_permission': required_permission,
                'user_role': user_role or session.get('role', 'unknown'),
                'privilege_escalation_attempt': True
            }
        )
    
    # Enhanced System Events
    def log_system_error(self, error_type, error_message, context=None, error_category=None):
        self._log_enhanced_event(
            logging.ERROR, 
            'SYSTEM_ERROR',
            {
                'error_type': error_type,
                'error_message': str(error_message),
                'error_category': error_category or 'unknown',
                'context': context or {},
                'requires_attention': error_category in ['database', 'security', 'permission']
            }
        )

    # Enhanced Token Operations
    def log_token_create(self, token_name, target_user_id, target_user_role, record_id, token_preview=None):
        self._log_enhanced_event(
            logging.INFO,
            'TOKEN_CREATE',
            {
                'token_name': token_name,                                   # Name of the created token
                'target_user_id': target_user_id,                          # User ID the token was created for
                'target_user_role': target_user_role,                      # Role of the user the token was created for
                'token_preview': token_preview,                            # Last 8 characters of token for identification
                'created_by_admin': session.get('user_id') != target_user_id  # Was this created by admin for another user?
            },
            table='user_tokens',
            record_id=record_id
        )

    def log_token_create_failed(self, token_name, reason, context=None):
        self._log_enhanced_event(
            logging.WARNING,
            'TOKEN_CREATE_FAILED',
            {
                'token_name': token_name or 'unknown',                     # Attempted token name
                'failure_reason': reason,                                  # Why the creation failed
                'context': context or {},                                  # Additional failure context
                'security_concern': reason in ['unauthorized_role', 'privilege_escalation']
            }
        )

    def log_token_revoke(self, token_id, token_name, target_user_id, revoked_status, reason='manual_admin_action'):
        self._log_enhanced_event(
            logging.WARNING if revoked_status else logging.INFO,
            'TOKEN_REVOKE',
            {
                'token_id': token_id,                                       # Database ID of the token
                'token_name': token_name,                                   # Name of the token being revoked/reinstated
                'target_user_id': target_user_id,                          # User whose token is being modified
                'action': 'revoked' if revoked_status else 'reinstated',   # What action was taken
                'reason': reason,                                          # Why the token was revoked/reinstated
                'security_action': revoked_status                          # Flag security-relevant revocations
            },
            table='user_tokens',
            record_id=token_id
        )

    def log_token_revoke_failed(self, token_id, reason):
        self._log_enhanced_event(
            logging.ERROR,
            'TOKEN_REVOKE_FAILED',
            {
                'token_id': token_id,                                       # Token ID that failed to revoke
                'failure_reason': reason,                                  # Why the revocation failed
                'requires_attention': True                                 # Flag for manual review
            }
        )

    def log_token_update(self, token_id, token_name, old_user_id, new_user_id, new_user_net_id):
        self._log_enhanced_event(
            logging.INFO,
            'TOKEN_UPDATE',
            {
                'token_id': token_id,                                       # Token being reassigned
                'token_name': token_name,                                   # Name of the token
                'old_owner_id': old_user_id,                               # Previous owner's user ID
                'new_owner_id': new_user_id,                               # New owner's user ID  
                'new_owner_net_id': new_user_net_id,                       # New owner's NetID for reference
                'ownership_change': True,                                  # Flag this as ownership transfer
                'security_action': True                                    # Flag for security review
            },
            table='user_tokens',
            record_id=token_id
        )

    def log_token_delete(self, token_id, token_name, target_user_id):
        self._log_enhanced_event(
            logging.WARNING,
            'TOKEN_DELETE',
            {
                'token_id': token_id,                                       # Token being permanently deleted
                'token_name': token_name,                                   # Name of deleted token
                'target_user_id': target_user_id,                          # User who owned the token
                'permanent_action': True,                                  # Flag as irreversible action
                'security_action': True                                    # Flag for security review
            },
            table='user_tokens',
            record_id=token_id
        )

def setup_audit_logging(app):
    """Initialize enhanced audit logging for the Flask app"""
    audit_logger = AuditLogger(app)
    return audit_logger

def get_audit_logger():
    """Get the audit logger from the current app context"""
    from flask import current_app
    return getattr(current_app, 'audit_logger', None)



