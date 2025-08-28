import sys, os, csv, math, time, ipaddress, logging
from io import StringIO
from datetime import datetime, timedelta, timezone
from urllib.parse import quote_plus
from flask import Blueprint, redirect, request, jsonify, render_template, session, abort
from init_db import db
from models import Safelist, User, Blocklist, BlockHistory, UserRole
from markupsafe import escape
from sqlalchemy import cast, String, asc, desc, or_
from functools import wraps
from zoneinfo import ZoneInfo
from api.sdn.routes import sdn_unblock
from logging_config.audit_logging import get_audit_logger
from api.auth.routes import (
    require_combined_authenticated,
    require_permission,
    get_user_permissions,
    role_required,
    UserRole
)
from dataclasses import dataclass
from typing import Optional
from contextlib import contextmanager

# Ensure the parent directory is in the path for proper module imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

# Blueprint for the safelist functionality with template folder configuration
safelist_bp = Blueprint('safelist', __name__, template_folder='templates')

# Local timezone for the application - Eastern Time Zone
local_tz = ZoneInfo("America/New_York")


# ========== CONFIGURATION CLASS ==========
class SafelistConfig:
    """
    Configuration constants for safelist operations.
    
    Contains pagination settings, validation rules, and column definitions
    for consistent safelist management across the application.
    """
    PAGINATION_SIZE = 20
    MIN_DURATION_HOURS = 1
    PERMANENT_DURATION_YEARS = 90
    VALID_SORT_COLUMNS = {
        "ip_address": Safelist.ip_address,
        "added_at": Safelist.added_at,
        "expires_at": Safelist.expires_at,
        "comment": Safelist.comment,
        "created_by": Safelist.created_by,
        "duration": Safelist.duration
    }
    SEARCH_FIELDS = [
        Safelist.ip_address,
        Safelist.comment,
        Safelist.created_by
    ]


# ========== DATA CLASSES ==========
@dataclass
class SafelistData:
    """
    Data class for safelist entry information.
    
    Provides a structured way to handle safelist data from form submissions
    and API requests with validation and type safety.
    """
    ip_address: str
    comment: str = ""
    add_method: str = "duration"
    time_added: str = ""
    duration: str = "24"
    expires_at: str = ""
    
    @classmethod
    def from_request(cls, data):
        """
        Create SafelistData from request data.
        
        Args:
            data (dict): Request data containing safelist information
            
        Returns:
            SafelistData: Structured safelist data object
        """
        return cls(
            ip_address=data.get("ip_address", "").strip(),
            comment=data.get("comment", ""),
            add_method=data.get("add_method", "duration"),
            time_added=data.get("time_added", ""),
            duration=data.get("duration", "24"),
            expires_at=data.get("expires_at", "")
        )


# ========== HELPER FUNCTIONS ==========
def get_request_type():
    """
    Determine if request is API or web interface.
    
    Returns:
        bool: True if API request (has Authorization header or JSON content)
    """
    return request.headers.get("Authorization", "").startswith("Bearer ") or request.is_json


def handle_response(is_api, success_msg=None, error_msg=None, status_code=200, data=None):
    """
    Unified response handler for API and web requests.
    
    Args:
        is_api (bool): Whether this is an API request
        success_msg (str): Success message to display
        error_msg (str): Error message to display
        status_code (int): HTTP status code
        data (dict): Additional data for API responses
        
    Returns:
        Response: JSON response for API or redirect for web
    """
    if error_msg:
        if is_api:
            return jsonify({"error": error_msg}), status_code
        else:
            return redirect(f"/safelist/?message={quote_plus(str(error_msg))}")
    
    if is_api:
        response = {"message": success_msg}
        if data:
            response.update(data)
        return jsonify(response), status_code
    else:
            return redirect(f"/safelist/?message={quote_plus(str(success_msg or ''))}")


def validate_ip_address(ip_address):
    """
    Validate IP address format.
    
    Args:
        ip_address (str): IP address to validate
        
    Returns:
        str: Error message if invalid, None if valid
    """
    if not ip_address:
        return "IP address is required"
    try:
        ipaddress.ip_network(ip_address, strict=False)
        return None
    except ValueError:
        return "Invalid IP address"


def log_and_return_error(audit, error_type, msg, context=None, error_category='validation'):
    """
    Log error and return message.
    
    Args:
        audit: Audit logger instance
        error_type (str): Type of error for logging
        msg (str): Error message
        context (dict): Additional context for logging
        error_category (str): Category of error
        
    Returns:
        str: Error message
    """
    if audit:
        audit.log_system_error(error_type, msg, context or {}, error_category=error_category)
    return msg


def get_user_info():
    """
    Get user ID and created_by information.
    
    Returns:
        int: User ID from session or token
    """
    user_id = session.get('user_id') or getattr(request, 'token_user', {}).get('id', None)
    return user_id if user_id else None


def get_user_permissions_safe(user_role):
    """
    Get user permissions with safe fallback.
    
    Args:
        user_role (str): User role string
        
    Returns:
        dict: User permissions dictionary
    """
    try:
        return get_user_permissions(UserRole(user_role))
    except ValueError:
        return {
            'can_create': False,
            'can_bulk_delete': False,
            'can_update': False,
            'can_delete': False,
            'can_upload_csv': False
        }


# ========== CONTEXT MANAGERS ==========
@contextmanager
def database_transaction(audit=None, operation_type="unknown"):
    """
    Context manager for database transactions with error handling.
    
    Args:
        audit: Audit logger instance
        operation_type (str): Type of operation for logging
        
    Yields:
        None: Context for database operations
    """
    try:
        yield
        db.session.commit()
        if audit:
            audit.log_operation_success(operation_type)
    except Exception as e:
        db.session.rollback()
        if audit:
            audit.log_operation_error(operation_type, str(e))
        raise


# ========== UTILITY CLASSES ==========
class SafelistValidator:
    """
    Validation utilities for safelist operations.
    
    Provides methods for validating safelist data and checking for conflicts
    with existing blocklist entries.
    """
    
    @staticmethod
    def validate_required_fields(data, required_fields):
        """
        Validate required fields are present.
        
        Args:
            data (SafelistData): Data object to validate
            required_fields (list): List of required field names
            
        Returns:
            str: Error message if validation fails, None if valid
        """
        for field in required_fields:
            if not getattr(data, field, None):
                return f"{field} is required"
        return None
    
    @staticmethod
    def validate_conflicts(ip_address):
        """
        Check for blocklist conflicts.
        
        Args:
            ip_address (str): IP address to check for conflicts
            
        Returns:
            list: List of conflicting entries with details
        """
        conflicting_entries = []
        
        # Check exact match
        exact_match = Blocklist.query.filter_by(ip_address=ip_address).first()
        if exact_match:
            conflicting_entries.append({
                'id': exact_match.id,
                'ip_address': exact_match.ip_address,
                'comment': exact_match.comment,
                'added_at': exact_match.added_at.isoformat() if exact_match.added_at else None,
                'expires_at': exact_match.expires_at.isoformat() if exact_match.expires_at else None,
                'type': 'exact'
            })
        
        # Check overlapping entries
        overlapping_entries = Blocklist.query.filter(Blocklist.ip_address.op('&&')(ip_address)).all()
        for entry in overlapping_entries:
            if entry.id not in [e['id'] for e in conflicting_entries]:
                conflicting_entries.append({
                    'id': entry.id,
                    'ip_address': entry.ip_address,
                    'comment': entry.comment,
                    'added_at': entry.added_at.isoformat() if entry.added_at else None,
                    'expires_at': entry.expires_at.isoformat() if entry.expires_at else None,
                    'type': 'overlap'
                })
        
        return conflicting_entries


class SafelistFormatter:
    """Formatting utilities for safelist responses"""
    
    @staticmethod
    def format_for_api(entries):
        """Format entries for API response"""
        return [SafelistFormatter.format_entry(entry) for entry in entries]
    
    @staticmethod
    def format_entry(entry):
        """Format single entry for API response"""
        return {
            'id': entry.id,
            'ip_address': entry.ip_address,
            'added_at': entry.added_at.strftime("%Y-%m-%d %H:%M:%S") if entry.added_at else None,
            'expires_at': entry.expires_at.strftime("%Y-%m-%d %H:%M:%S") if entry.expires_at else None,
            'duration_hours': entry.duration.total_seconds() / 3600 if entry.duration else None,
            'comment': entry.comment,
            'created_by': entry.created_by
        }


class SafelistOperationFactory:
    """Factory for creating and updating safelist entries"""
    
    @staticmethod
    def create_entry(data, user_id, expires_at, duration):
        """
        Create new safelist entry.
        
        Args:
            data (SafelistData): Data for the new entry
            user_id (int): ID of the user creating the entry
            expires_at (datetime): Expiration time for the entry
            duration (timedelta): Duration for the entry
            
        Returns:
            Safelist: Created Safelist model instance
        """
        entry = Safelist()
        entry.ip_address = data.ip_address
        entry.added_at = datetime.now(local_tz).replace(tzinfo=None)
        entry.expires_at = expires_at.replace(tzinfo=None)
        entry.duration = duration
        entry.comment = data.comment
        entry.created_by = user_id
        return entry
    
    @staticmethod
    def update_entry(entry, data, expires_at, duration):
        """
        Update existing safelist entry.
        
        Args:
            entry (Safelist): Existing Safelist model instance
            data (SafelistData): New data for the entry
            expires_at (datetime): Expiration time for the entry
            duration (timedelta): Duration for the entry
            
        Returns:
            Safelist: Updated Safelist model instance
        """
        entry.added_at = datetime.now(local_tz).replace(tzinfo=None)
        entry.expires_at = expires_at.replace(tzinfo=None)
        entry.duration = duration
        entry.comment = data.comment
        return entry


class QueryBuilder:
    """Query building utilities"""
    
    @staticmethod
    def build_search_query(base_query, search_term):
        """
        Build search query with filters.
        
        Args:
            base_query: Base query object
            search_term (str): Search term for filtering
            
        Returns:
            Query: Modified query object
        """
        if not search_term:
            return base_query
        
        return base_query.filter(
            or_(*[
                cast(field, String).ilike(f"%{search_term}%")
                for field in SafelistConfig.SEARCH_FIELDS
            ])
        )
    
    @staticmethod
    def build_sort_expression(sort_column, sort_order):
        """
        Build sort expression.
        
        Args:
            sort_column (str): Column to sort by
            sort_order (str): Sort order ('asc' or 'desc')
            
        Returns:
            Expression: SQLAlchemy sort expression
        """
        column = SafelistConfig.VALID_SORT_COLUMNS.get(sort_column, Safelist.added_at)
        return asc(column) if sort_order == "asc" else desc(column)


# ========== DECORATORS ==========
def with_audit_logging(operation_type):
    """Decorator for audit logging"""
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            audit = get_audit_logger()
            try:
                result = func(*args, audit=audit, **kwargs)
                return result
            except Exception as e:
                if audit:
                    audit.log_system_error(f'{operation_type}_exception', str(e), {}, error_category='database')
                raise
        return wrapper
    return decorator


def validate_permissions(required_permission):
    """Decorator for permission validation"""
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            # Get user role
            user_role = session.get('role')
            token_user = getattr(request, 'token_user', None)
            if not user_role and token_user:
                user_role = getattr(token_user, 'role', None)
            
            permissions = get_user_permissions_safe(user_role)
            
            if not permissions.get(required_permission, False):
                audit = get_audit_logger()
                if audit:
                    audit.log_access_denied('safelist_operation', required_permission, user_role)
                is_api = get_request_type()
                return handle_response(is_api, error_msg="Forbidden", status_code=403)
            
            kwargs['permissions'] = permissions
            kwargs['user_role'] = user_role
            return func(*args, **kwargs)
        return wrapper
    return decorator


# ========== ORIGINAL FUNCTIONS (KEPT AS-IS) ==========
def calculate_expiration(data, local_tz, audit=None, ip_address=None, is_api=False):
    """Calculate expiration time and duration for safelist entries"""
    now = datetime.now(local_tz)
    time_added_str = data.get("time_added", "")
    add_method = data.get("add_method", "duration")

    time_added = now if not time_added_str else datetime.strptime(time_added_str, "%Y-%m-%dT%H:%M").replace(tzinfo=local_tz)

    try:
        if add_method == "block_forever":
            duration = timedelta(days=365 * SafelistConfig.PERMANENT_DURATION_YEARS)
            expires_at = time_added + duration

        elif add_method == "date":
            expires_at_str = data.get("expires_at", "")
            if not expires_at_str:
                msg = "Unblock time required"
                if audit:
                    audit.log_system_error('safelist_create_failed', msg, {'ip_address': ip_address}, error_category='validation')
                return None, None, msg

            expires_at = datetime.strptime(expires_at_str, "%Y-%m-%dT%H:%M").replace(tzinfo=local_tz)
            duration = expires_at - time_added
            if duration.total_seconds() < 3600:
                msg = "Duration must be at least 1 hour"
                if audit:
                    audit.log_system_error('safelist_create_failed', msg, {'ip_address': ip_address}, error_category='validation')
                return None, None, msg

        else:  # duration method
            hours = int(data.get("duration", 24))
            if hours < SafelistConfig.MIN_DURATION_HOURS:
                raise ValueError("Invalid duration")
            duration = timedelta(hours=hours)
            expires_at = time_added + duration

        return expires_at, duration, None

    except Exception as e:
        msg = "Invalid duration"
        if audit:
            audit.log_system_error('safelist_create_failed', msg, {'ip_address': ip_address}, error_category='validation')
        return None, None, msg


def check_subnet_overlap(new_ip_str, existing_entries):
    """Check if a new IP/subnet overlaps with any existing entries"""
    try:
        new_network = ipaddress.ip_network(new_ip_str, strict=False)
        for entry in existing_entries:
            try:
                existing_network = ipaddress.ip_network(entry.ip_address, strict=False)
                if new_network.overlaps(existing_network):
                    return True
            except ValueError:
                continue    
        return False
    except ValueError:
        return False


# ========== MAIN ROUTES ==========
@safelist_bp.route('/', methods=['GET', 'POST'])
@require_combined_authenticated('admin', 'editor', 'viewer')
def home():
    """
    Main safelist route handler - displays safelist entries and handles new IP additions.
    
    GET: Renders the safelist table with search, sort, and pagination functionality
    POST: Adds new IP addresses to the safelist with various duration options
    
    Features:
    - Pagination and sorting
    - Search functionality
    - Bulk operations
    - Conflict detection with blocklist
    - SDN integration
    - Comprehensive audit logging
    
    Returns:
        str: Rendered safelist page with data
    """
    message = request.args.get("message")
    
    # Get user role safely
    user_role = session.get('role')
    token_user = getattr(request, 'token_user', None)
    if not user_role and token_user:
        user_role = getattr(token_user, 'role', None)

    permissions = get_user_permissions_safe(user_role)
    audit = get_audit_logger()
    is_api = get_request_type()
    
    if request.method == "POST":
        # Check permissions
        if not permissions['can_create']:
            if audit:
                audit.log_access_denied('safelist_create', 'can_create', user_role)
            return handle_response(is_api, error_msg="Forbidden", status_code=403)
        
        try:
            # Extract and validate data
            raw_data = request.get_json() if is_api else request.form
            data = SafelistData.from_request(raw_data)
            
            # Validate IP address
            ip_error = validate_ip_address(data.ip_address)
            if ip_error:
                log_and_return_error(audit, 'safelist_create_failed', ip_error, {'ip_address': data.ip_address})
                return handle_response(is_api, error_msg=ip_error, status_code=400)
            
            # Calculate expiration
            expires_at, duration, error_msg = calculate_expiration(raw_data, local_tz, audit, data.ip_address, is_api)
            if error_msg:
                return handle_response(is_api, error_msg=error_msg, status_code=400)

            # Check for blocklist conflicts
            conflicting_entries = SafelistValidator.validate_conflicts(data.ip_address)
            if conflicting_entries:
                return jsonify({
                    "error": "IP conflicts with blocklist entries",
                    "conflicts": conflicting_entries,
                    "conflict_type": "blocklist_conflict"
                }), 409
            
            # Check for existing entry or create new one
            existing_entry = Safelist.query.filter_by(ip_address=data.ip_address).first()
            created_by = get_user_info()
            
            if existing_entry:
                # Update existing entry logic
                current_expires = existing_entry.expires_at
                if current_expires and expires_at <= current_expires:
                    final_expires = existing_entry.expires_at
                    final_duration = existing_entry.duration
                    message = "IP already existed in safelist with longer time"
                else:
                    final_expires = expires_at
                    final_duration = duration
                    message = "IP already existed in safelist. Updated to longer expiry"

                ip_entry = SafelistOperationFactory.update_entry(existing_entry, data, final_expires, final_duration)
            else:
                # Create new entry
                ip_entry = SafelistOperationFactory.create_entry(data, created_by, expires_at, duration)
                db.session.add(ip_entry)

            db.session.commit()

            if audit:
                audit.log_safelist_update(record_id=ip_entry.id, ip_address=ip_entry.ip_address,
                                        old_values={}, new_values={}, method_context=data.add_method)
            
            return handle_response(is_api, success_msg=message, data={"ip": ip_entry.ip_address})

        except Exception as e:
            db.session.rollback()
            msg = f"Unexpected error: {str(e)}"
            log_and_return_error(audit, 'safelist_create_exception', msg, error_category='database')
            return handle_response(is_api, error_msg=msg, status_code=500)

    # GET Method - Display safelist entries
    try:
        # Extract pagination parameters
        search_term = request.args.get("search", "").strip()
        sort_column = request.args.get("sort", "added_at")
        sort_order = request.args.get("order", "desc")
        page = request.args.get("page", 1, type=int)
        limit = request.args.get("limit", 50, type=int)
        offset = (page - 1) * limit

        # Build query
        query = Safelist.query
        query = QueryBuilder.build_search_query(query, search_term)
        sort_expr = QueryBuilder.build_sort_expression(sort_column, sort_order)
        
        # Execute query
        total_ips = query.count()
        ips = query.order_by(sort_expr).offset(offset).limit(limit).all()
        total_pages = math.ceil(total_ips / limit)

    except Exception as e:
        if audit:
            audit.log_system_error('safelist_fetch_failed', str(e), {'search_term': search_term}, error_category='database')
        ips, total_pages, page = [], 1, 1

    return render_template(
        "safelist.html",
        ips=ips,
        show_add_form=permissions['can_create'],
        show_bulk_delete=permissions['can_bulk_delete'],
        show_edit_buttons=permissions['can_update'],
        show_delete_buttons=permissions['can_delete'],
        show_upload_csv=permissions['can_upload_csv'],
        message=message,
        current_page=page,
        total_pages=total_pages,
        request=request,
        limit=limit
    )


@safelist_bp.route("/search", methods=["GET"])
@require_combined_authenticated('admin', 'editor', 'viewer')
@with_audit_logging('safelist_search')
def search_ip(audit=None):
    """
    Search safelist entries by partial IP address or exact match.
    
    Returns JSON with matching entries limited to 20 results.
    Query parameter: ?ip=192.168 returns all entries that match that string.
    
    Args:
        audit: Audit logger instance (injected by decorator)
        
    Returns:
        dict: JSON response with matching entries or error message
    """
    query = request.args.get("ip", "").strip()
    is_api = get_request_type()

    if not query:
        msg = 'Missing ip parameter'
        log_and_return_error(audit, 'safelist_search_failed', msg)
        return handle_response(is_api, error_msg=msg, status_code=400)

    try:
        matches = Safelist.query.filter(cast(Safelist.ip_address, String).ilike(f"%{query}%")).all()
        results = SafelistFormatter.format_for_api(matches)

        if audit:
            audit._log_enhanced_event(logging.INFO, 'SAFELIST_SEARCH', 
                                    {'query': query, 'results_count': len(results)})

        if is_api:
            return jsonify(results), 200
        else:
            message = f"{len(results)} match(es) found for search: {query}"
            return handle_response(is_api, success_msg=message)

    except Exception as e:
        msg = f"Search failed: {str(e)}"
        log_and_return_error(audit, 'safelist_search_exception', msg, {'query': query}, 'database')
        return handle_response(is_api, error_msg=msg, status_code=500)


@safelist_bp.route("/update", methods=["POST"])
@require_combined_authenticated('admin', 'editor')
@validate_permissions('can_update')
@with_audit_logging('safelist_update')
def update(permissions=None, user_role=None, audit=None):
    """
    Update an existing safelist entry with new IP address, comment, or expiration time.
    
    Supports three update methods: time (specific datetime), duration (extend by hours), or safelist_forever.
    Creates backup in historical records before making changes.
    
    Args:
        permissions (dict): User permissions (injected by decorator)
        user_role (str): User role (injected by decorator)
        audit: Audit logger instance (injected by decorator)
        
    Returns:
        str: Redirect to safelist page with success/error message
    """
    is_api = get_request_type()

    try:
        data = request.get_json() if is_api else request.form
        entry_id = data.get("entry_id")
        ip_entry = Safelist.query.get(entry_id)

        if not ip_entry:
            msg = "IP not found"
            log_and_return_error(audit, 'safelist_update_failed', msg, {'entry_id': entry_id})
            return handle_response(is_api, error_msg=msg, status_code=404)

        # Store old values for audit
        old_values = {
            'ip_address': ip_entry.ip_address,
            'comment': ip_entry.comment,
            'added_at': ip_entry.added_at.isoformat() if ip_entry.added_at else None,
            'expires_at': ip_entry.expires_at.isoformat() if ip_entry.expires_at else None,
            'duration_hours': ip_entry.duration.total_seconds() / 3600 if ip_entry.duration else None
        }

        # Extract and validate new data
        new_ip_address = data.get("ip_address", "").strip()
        new_comment = data.get("comment", "").strip()
        added_at_str = data.get("added_at", "").strip()
        add_method = data.get("add_method", "date")

        # Validate required fields
        if not new_ip_address or not added_at_str:
            msg = "Missing required fields: ip_address or added_at"
            log_and_return_error(audit, 'safelist_update_failed', msg, {'entry_id': entry_id})
            return handle_response(is_api, error_msg=msg, status_code=400)

        # Validate IP
        ip_error = validate_ip_address(new_ip_address)
        if ip_error:
            log_and_return_error(audit, 'safelist_update_failed', ip_error, 
                               {'entry_id': entry_id, 'ip_address': new_ip_address})
            return handle_response(is_api, error_msg=ip_error, status_code=400)

        # Parse added_at
        try:
            added_at = datetime.strptime(added_at_str, "%Y-%m-%dT%H:%M").replace(tzinfo=local_tz)
        except ValueError:
            msg = "Invalid added_at date format"
            log_and_return_error(audit, 'safelist_update_failed', msg, {'entry_id': entry_id})
            return handle_response(is_api, error_msg=msg, status_code=400)

        # Calculate expiration (keeping original logic)
        if add_method == "block_forever":
            duration = timedelta(days=365 * SafelistConfig.PERMANENT_DURATION_YEARS)
            expires_at = added_at + duration
        elif add_method == "duration":
            try:
                duration_hours = int(data.get("duration", 24))
                if duration_hours < 1:
                    raise ValueError()
                duration = timedelta(hours=duration_hours)
                expires_at = added_at + duration
            except:
                msg = "Invalid duration"
                log_and_return_error(audit, 'safelist_update_failed', msg, {'entry_id': entry_id})
                return handle_response(is_api, error_msg=msg, status_code=400)
        else:  # date method
            expires_at_str = data.get("expires_at", "").strip()
            if not expires_at_str:
                msg = "Missing expires_at field"
                log_and_return_error(audit, 'safelist_update_failed', msg, {'entry_id': entry_id})
                return handle_response(is_api, error_msg=msg, status_code=400)
            try:
                expires_at = datetime.strptime(expires_at_str, "%Y-%m-%dT%H:%M").replace(tzinfo=local_tz)
                duration = expires_at - added_at
                if duration.total_seconds() < 3600:
                    raise ValueError()
            except:
                msg = "Invalid expires_at date or duration too short"
                log_and_return_error(audit, 'safelist_update_failed', msg, {'entry_id': entry_id})
                return handle_response(is_api, error_msg=msg, status_code=400)

        # Check for duplicates
        existing_entry = Safelist.query.filter(Safelist.ip_address == new_ip_address, Safelist.id != entry_id).first()
        if existing_entry:
            msg = f"IP address {new_ip_address} already exists in safelist"
            log_and_return_error(audit, 'safelist_update_failed', msg, {'entry_id': entry_id})
            return handle_response(is_api, error_msg=msg, status_code=400)

        # Update entry
        ip_entry.ip_address = new_ip_address
        ip_entry.comment = new_comment
        ip_entry.added_at = added_at.replace(tzinfo=None)
        ip_entry.expires_at = expires_at.replace(tzinfo=None)
        ip_entry.duration = duration

        db.session.commit()

        # New values for audit
        new_values = {
            'ip_address': ip_entry.ip_address,
            'comment': ip_entry.comment,
            'added_at': ip_entry.added_at.isoformat() if ip_entry.added_at else None,
            'expires_at': ip_entry.expires_at.isoformat() if ip_entry.expires_at else None,
            'duration_hours': ip_entry.duration.total_seconds() / 3600 if ip_entry.duration else None
        }

        if audit:
            audit.log_safelist_update(record_id=ip_entry.id, ip_address=ip_entry.ip_address,
                                    old_values=old_values, new_values=new_values, method_context=add_method)

        return handle_response(is_api, success_msg="IP updated successfully", data={"ip": ip_entry.ip_address})

    except Exception as e:
        db.session.rollback()
        msg = f"Database error: {str(e)}"
        log_and_return_error(audit, 'safelist_update_exception', msg, {'entry_id': entry_id}, 'database')
        return handle_response(is_api, error_msg=msg, status_code=500)


@safelist_bp.route("/delete_bulk", methods=["POST"])
@require_combined_authenticated('admin', 'editor')
@validate_permissions('can_bulk_delete')
@with_audit_logging('safelist_delete')
def bulk_delete(permissions=None, user_role=None, audit=None):
    """
    Handles deletion of one or more safelist entries by ID.
    
    Expects JSON with array of IDs: { "ids": [<id1>, <id2>, ...] }
    Works with both API (token) and web UI (form submission).
    
    Args:
        permissions (dict): User permissions (injected by decorator)
        user_role (str): User role (injected by decorator)
        audit: Audit logger instance (injected by decorator)
        
    Returns:
        str: Redirect to safelist page with success/error message
    """
    is_api = get_request_type()

    try:
        # Extract IDs
        if is_api:
            data = request.get_json()
            ids = data.get("ids", []) if data else []
        else:
            ids = request.form.getlist("ids")

        if not ids:
            msg = "No IDs provided"
            log_and_return_error(audit, 'safelist_delete_failed', msg, 
                               {'received_data': data if is_api else request.form.to_dict()})
            return handle_response(is_api, error_msg=msg, status_code=400)

        # Collect IPs and delete
        ip_addresses = []
        deleted_count = 0

        for entry_id in ids:
            ip_entry = Safelist.query.get(entry_id)
            if ip_entry:
                ip_addresses.append(ip_entry.ip_address)
                db.session.delete(ip_entry)
                deleted_count += 1

        db.session.commit()

        if audit:
            audit.log_safelist_delete(count=deleted_count, ip_addresses=ip_addresses)

        success_message = f"Deleted {deleted_count} entries."
        data = {"deleted_count": deleted_count, "deleted_ips": ip_addresses} if is_api else None
        
        return handle_response(is_api, success_msg=success_message, data=data)

    except Exception as e:
        db.session.rollback()
        msg = f"Deletion failed: {str(e)}"
        log_and_return_error(audit, 'safelist_delete_exception', msg, 
                           {'ids': ids if 'ids' in locals() else 'unknown'}, 'database')
        return handle_response(is_api, error_msg=msg, status_code=500)


@safelist_bp.route("/override_conflict", methods=["POST"])
@require_combined_authenticated('admin', 'editor')
@validate_permissions('can_create')
@with_audit_logging('safelist_override')
def override_conflict(permissions=None, user_role=None, audit=None):
    """
    Override blocklist conflicts and add IP to safelist.
    
    This endpoint allows administrators to force-add an IP to the safelist
    even when it conflicts with existing blocklist entries. This should be
    used carefully and only in exceptional circumstances.
    
    Args:
        permissions (dict): User permissions (injected by decorator)
        user_role (str): User role (injected by decorator)
        audit: Audit logger instance (injected by decorator)
        
    Returns:
        str: Redirect to safelist page with success/error message
    """
    is_api = get_request_type()
    
    try:
        raw_data = request.get_json() if is_api else request.form
        data = SafelistData.from_request(raw_data)
        conflict_ids = raw_data.get("conflict_ids", [])
        
        # Validate inputs
        ip_error = validate_ip_address(data.ip_address)
        if ip_error:
            log_and_return_error(audit, 'safelist_override_failed', ip_error, {'ip_address': data.ip_address})
            return handle_response(is_api, error_msg=ip_error, status_code=400)

        if not conflict_ids:
            msg = "No conflict IDs provided"
            log_and_return_error(audit, 'safelist_override_failed', msg, {'ip_address': data.ip_address})
            return handle_response(is_api, error_msg=msg, status_code=400)

        # Calculate expiration
        expires_at, duration, error_msg = calculate_expiration(raw_data, local_tz, audit, data.ip_address, is_api)
        if error_msg:
            return handle_response(is_api, error_msg=error_msg, status_code=400)

        # Delete conflicting blocklist entries
        deleted_entries = []
        for conflict_id in conflict_ids:
            blocklist_entry = Blocklist.query.get(conflict_id)
            if blocklist_entry:
                # Add to block history
                history_entry = BlockHistory()
                history_entry.ip_address = blocklist_entry.ip_address
                history_entry.created_by = blocklist_entry.created_by
                history_entry.comment = blocklist_entry.comment
                history_entry.added_at = blocklist_entry.added_at
                history_entry.unblocked_at = blocklist_entry.expires_at
                db.session.add(history_entry)
                
                # Try to unblock from SDN
                try:
                    sdn_unblock(blocklist_entry.ip_address, expiry_time=blocklist_entry.expires_at, remark=f"Overridden by safelist: {data.comment}")
                except Exception as sdn_error:
                    print(f"SDN unblock failed (continuing anyway): {sdn_error}")
                    if audit:
                        audit.log_system_error('sdn_unblock_failed', str(sdn_error), 
                                             {'ip_address': blocklist_entry.ip_address}, 
                                             error_category='external_api')
                
                deleted_entries.append(blocklist_entry.ip_address)
                db.session.delete(blocklist_entry)
        
        # Create or update safelist entry
        created_by = get_user_info()
        existing_safelist_entry = Safelist.query.filter_by(ip_address=data.ip_address).first()
        
        if existing_safelist_entry:
            # Update existing entry
            current_expires = existing_safelist_entry.expires_at
            if current_expires and expires_at <= current_expires:
                final_expires = existing_safelist_entry.expires_at
                final_duration = existing_safelist_entry.duration
                message = "IP already existed in safelist with longer time"
            else:
                final_expires = expires_at
                final_duration = duration
                message = "IP already existed in safelist. Updated to longer expiry"

            ip_entry = SafelistOperationFactory.update_entry(existing_safelist_entry, data, final_expires, final_duration)
        else:
            # Create new entry
            ip_entry = SafelistOperationFactory.create_entry(data, created_by, expires_at, duration)
            db.session.add(ip_entry)
        
        db.session.commit()
        
        # Audit logging
        if audit:
            if existing_safelist_entry:
                audit.log_safelist_update(
                    record_id=ip_entry.id,
                    ip_address=ip_entry.ip_address,
                    old_values={},
                    new_values={},
                    method_context=data.add_method
                )
            else:
                audit.log_safelist_create(
                    ip_address=ip_entry.ip_address,
                    duration_hours=duration.total_seconds() / 3600,
                    comment=ip_entry.comment,
                    record_id=ip_entry.id,
                    method_context=data.add_method,
                    time_added=raw_data.get("time_added", ""),
                    expires_at=expires_at
                )
            
            audit._log_enhanced_event(
                logging.INFO,
                'SAFELIST_OVERRIDE',
                {
                    'ip_address': ip_entry.ip_address,
                    'deleted_blocklist_entries': deleted_entries,
                    'user': created_by
                }
            )
        
        # Prepare message
        if existing_safelist_entry:
            message = f"{message}. Deleted {len(deleted_entries)} conflicting blocklist entries."
        else:
            message = f"IP added to safelist successfully. Deleted {len(deleted_entries)} conflicting blocklist entries."
        
        data_response = {"ip": ip_entry.ip_address, "deleted_entries": deleted_entries} if is_api else None
        return handle_response(is_api, success_msg=message, data=data_response)
            
    except Exception as e:
        db.session.rollback()
        msg = f"Unexpected error during override: {str(e)}"
        log_and_return_error(audit, 'safelist_override_exception', msg, error_category='database')
        return handle_response(is_api, error_msg=msg, status_code=500)


@safelist_bp.route("/upload_csv", methods=["POST"])
@role_required('admin', 'editor')
@require_permission('can_upload_csv')
@with_audit_logging('safelist_csv_upload')
def upload_safelist_csv(audit=None):
    """
    Upload and process a CSV file to batch add or update safelist entries.
    
    Expected CSV columns: ip_address, comment, duration (in hours)
    Validates IP addresses, checks for blocklist conflicts, and processes each row.
    Updates existing entries or creates new ones.
    
    Args:
        audit: Audit logger instance (injected by decorator)
        
    Returns:
        str: Redirect to safelist page with success/error message
    """
    start_time = time.time()
    
    # Validate file upload
    if "file" not in request.files:
        log_and_return_error(audit, 'safelist_csv_upload_failed', 'No file uploaded')
        return redirect("/safelist/?message=" + quote_plus("No file uploaded"))
    
    file = request.files["file"]
    if not file or not file.filename or not file.filename.endswith('.csv'):
        log_and_return_error(audit, 'safelist_csv_upload_failed', 'Invalid file format', 
                           {'filename': file.filename if file else 'no_file'})
        return redirect("/safelist/?message=" + quote_plus("Invalid file format"))
    
    # Parse CSV
    try:
        stream = StringIO(file.stream.read().decode("utf-8"))
        csv_input = csv.DictReader(stream)
    except Exception as e:
        log_and_return_error(audit, 'safelist_csv_upload_failed', f'CSV parse error: {str(e)}', 
                           {'filename': file.filename})
        return redirect("/safelist/?message=" + quote_plus(f"CSV parse error: {str(e)}"))
    
    # Initialize counters
    added = 0
    updated = 0
    errors = []
    
    # Process each row
    for row_num, row in enumerate(csv_input, start=2):
        # Validate IP
        raw_ip = row.get("ip_address", "").strip()
        try:
            ip_address = str(ipaddress.ip_network(raw_ip, strict=False))
        except ValueError:
            error_msg = f"Row {row_num}: Invalid IP or subnet '{raw_ip}'"
            errors.append(error_msg)
            log_and_return_error(audit, 'safelist_csv_row_failed', error_msg, 
                               {'row': row_num, 'ip': raw_ip})
            continue
        
        # Extract data
        comment = row.get("comment", "").strip()
        duration_input = row.get("duration", "24").strip()
        
        # Check blocklist conflicts
        blocklist_entries = Blocklist.query.all()
        if check_subnet_overlap(ip_address, blocklist_entries):
            error_msg = f"Row {row_num}: IP '{ip_address}' overlaps with blocklist"
            errors.append(error_msg)
            log_and_return_error(audit, 'safelist_csv_row_failed', error_msg, 
                               {'row': row_num, 'ip': ip_address}, 'security')
            continue
        
        # Validate duration
        try:
            duration_hours = int(duration_input)
            if duration_hours < SafelistConfig.MIN_DURATION_HOURS:
                error_msg = f"Row {row_num}: Duration must be at least 1 hour"
                errors.append(error_msg)
                log_and_return_error(audit, 'safelist_csv_row_failed', error_msg, 
                                   {'row': row_num, 'duration': duration_input})
                continue
            duration = timedelta(hours=duration_hours)
        except (ValueError, TypeError):
            error_msg = f"Row {row_num}: Invalid duration '{duration_input}'"
            errors.append(error_msg)
            log_and_return_error(audit, 'safelist_csv_row_failed', error_msg, 
                               {'row': row_num, 'duration': duration_input})
            continue
        
        # Process entry
        now = datetime.now(timezone.utc)
        expires_at = now + duration
        existing_entry = Safelist.query.filter_by(ip_address=ip_address).first()
        
        if existing_entry:
            # Update existing entry
            current_expires = existing_entry.expires_at
            if current_expires and current_expires.tzinfo is None:
                current_expires = current_expires.replace(tzinfo=timezone.utc)
            
            if current_expires and expires_at <= current_expires:
                final_expires = existing_entry.expires_at
                final_duration = existing_entry.duration
            else:
                final_expires = expires_at.replace(tzinfo=None)
                final_duration = duration
            
            existing_entry.added_at = now.replace(tzinfo=None)
            existing_entry.expires_at = final_expires
            existing_entry.duration = final_duration
            existing_entry.comment = comment
            updated += 1
        else:
            # Create new entry
            entry = Safelist()
            entry.ip_address = ip_address
            entry.comment = comment
            entry.added_at = now.replace(tzinfo=None)
            entry.expires_at = expires_at.replace(tzinfo=None)
            entry.duration = duration
            entry.created_by = session.get('user_id')
            db.session.add(entry)
            added += 1
    
    # Commit changes
    try:
        db.session.commit()
        
        processing_time = time.time() - start_time
        if audit:
            audit.log_safelist_csv_upload(
                added_count=added,
                updated_count=updated,
                error_count=len(errors),
                filename=file.filename,
                processing_time=processing_time
            )
            
    except Exception as e:
        db.session.rollback()
        error_msg = f"Database commit error: {str(e)}"
        errors.append(error_msg)
        log_and_return_error(audit, 'safelist_csv_commit_failed', error_msg, 
                           {
                               'added_before_error': added,
                               'updated_before_error': updated,
                               'filename': file.filename
                           }, 'database')
    
    # Prepare response message
    message = f"{added} IP(s) added, {updated} IP(s) updated"
    if errors:
        detailed_errors = " | ".join(errors)
        message += f" with {len(errors)} error(s): {detailed_errors}"
    
    return redirect("/safelist/?message=" + quote_plus(message))