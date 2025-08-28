"""
User Management Routes

This module provides all user management functionality including:
- User listing and search
- User creation with role assignment
- User updates (role and token changes)
- User revocation and reinstatement
- Comprehensive audit logging for all operations

All routes require admin privileges and include detailed audit logging
for security and compliance purposes.
"""

import secrets
import logging
from flask import Blueprint, request, render_template, redirect, url_for, flash, session
import sys
import os
from datetime import datetime, timezone
from werkzeug.security import generate_password_hash

# Add backend directory to path for absolute imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))
from init_db import db
from models import User, UserRole, UserToken
from api.auth.routes import (
    role_required,
)
from logging_config.audit_logging import get_audit_logger

# Create blueprint for user management routes
users_bp = Blueprint('users', __name__, template_folder='templates')

@users_bp.route('/', methods=['GET'])
@role_required('admin')
def user_management():
    """
    Display the user management page with filtering, search, and pagination.
    
    This route provides a comprehensive interface for viewing and managing
    all users in the system. It supports filtering by role, searching by
    net_id, sorting by various fields, and pagination for large user lists.
    
    Query Parameters:
        role: Filter users by role (admin, editor, viewer)
        search: Search users by net_id (partial match)
        sort: Sort field (id, net_id, role, added_at)
        order: Sort order (asc, desc)
        page: Page number for pagination
        limit: Number of users per page
    
    Returns:
        Rendered template with user list and management interface
    """
    audit = get_audit_logger()
    
    try:
        # Extract and validate query parameters
        role_filter = request.args.get('role', '')
        search_term = request.args.get('search', '').strip()
        sort_field = request.args.get('sort', 'id')
        sort_order = request.args.get('order', 'asc')
        page = int(request.args.get('page', 1))
        limit = int(request.args.get('limit', 10))

        # Define valid sort options with their corresponding model fields
        sort_options = {
            "id": User.id,
            "net_id": User.net_id,
            "role": User.role,
            "added_at": User.added_at
        }

        # Apply sorting with fallback to ID if invalid field provided
        sort_column = sort_options.get(sort_field, User.id)
        sort_column = sort_column.desc() if sort_order == 'desc' else sort_column.asc()

        # Start with base query
        query = User.query

        # Get valid roles for validation
        valid_roles = [role.value for role in UserRole]

        # Apply role filter if provided
        if role_filter:
            if role_filter in valid_roles:
                query = query.filter_by(role=UserRole(role_filter))
            else:
                role_filter = ''  # Reset invalid filter

        # Apply search filter if provided
        if search_term:
            query = query.filter(User.net_id.ilike(f"%{search_term}%"))

        # Calculate pagination
        total_users = query.count()
        users = query.order_by(sort_column).offset((page - 1) * limit).limit(limit).all()
        total_pages = (total_users + limit - 1) // limit

        # Load token information for each user
        for user in users:
            try:
                # Get all tokens for this user using the relationship
                user.token_ids = [token.id for token in user.user_tokens if hasattr(token, 'revoked') and not token.revoked]
                user.token_count = len(user.token_ids)
            except Exception as token_error:
                # If there's an issue with token loading, set empty values
                user.token_ids = []
                user.token_count = 0
                print(f"Token loading error for user {user.net_id}: {token_error}")  # Debug print
                if audit:
                    audit.log_system_error(
                        'user_token_loading_failed',
                        str(token_error),
                        {'user_id': user.id, 'user_net_id': user.net_id},
                        error_category='database'
                    )

        # Audit successful user list access
        if audit:
            audit._log_enhanced_event(
                logging.INFO,
                'USER_MANAGEMENT_ACCESS',
                {
                    'action_type': 'view_user_list',
                    'total_users_displayed': len(users),
                    'search_filters': {
                        'role_filter': role_filter,
                        'search_term': search_term,
                        'sort_field': sort_field,
                        'sort_order': sort_order
                    },
                    'pagination': {
                        'page': page,
                        'limit': limit,
                        'total_pages': total_pages
                    }
                },
                table='users'
            )

        # Render the user management template with all necessary data
        return render_template('users.html',
                               users=users,
                               page=page,
                               pages=total_pages,
                               sort=sort_field,
                               order=sort_order,
                               role=role_filter,
                               search=search_term,
                               limit=limit)

    except Exception as e:
        # Log any errors that occur during user list access
        print(f"User management error: {e}")  # Debug print
        import traceback
        traceback.print_exc()  # Print full traceback
        if audit:
            audit.log_system_error(
                'user_management_access_failed',
                str(e),
                {
                    'search_term': search_term if 'search_term' in locals() else 'unknown',
                    'role_filter': role_filter if 'role_filter' in locals() else 'unknown'
                },
                error_category='database'
            )
        flash(f"Error loading user management page: {str(e)}", "danger")
        # Instead of redirecting, render the template with empty data to show the error
        return render_template('users.html',
                               users=[],
                               page=1,
                               pages=0,
                               sort='id',
                               order='asc',
                               role='',
                               search='',
                               limit=10)


@users_bp.route('/add-user', methods=['POST'])
@role_required('admin')
def add_user():
    """
    Create a new user with the specified role and credentials.
    
    This route handles user creation with validation of all required fields,
    duplicate checking, and secure password generation. A temporary password
    is generated and displayed to the admin for initial user setup.
    
    Form Parameters:
        net_id: Unique network ID for the user
        token: API authentication token (minimum 32 characters)
        role: User role (admin, editor, viewer)
    
    Returns:
        Redirect to user management page with success/error message
    """
    audit = get_audit_logger()
    
    try:
        # Extract form data
        net_id = request.form.get('net_id')
        role = request.form.get('role')

        # Validate required fields
        if not net_id or not role:
            if audit:
                audit.log_system_error(
                    'user_create_failed',
                    'Missing required fields',
                    {
                        'net_id': net_id,
                        'role': role,
                        'missing_fields': [f for f in ['net_id', 'role'] if not request.form.get(f)]
                    },
                    error_category='validation'
                )
            flash("Net ID and Role are required.", "danger")
            return redirect(url_for('users.user_management'))

        # Check for existing user to prevent duplicates
        existing_user = db.session.query(User).filter_by(net_id=net_id).first()
        if existing_user:
            if audit:
                audit.log_system_error(
                    'user_create_failed',
                    'User already exists',
                    {
                        'net_id': net_id,
                        'existing_user_id': existing_user.id,
                        'existing_user_role': existing_user.role.value if existing_user.role else 'unknown'
                    },
                    error_category='validation'
                )
            flash("User with this Net ID already exists.", "danger")
            return redirect(url_for('users.user_management'))

        # Validate and convert role to enum
        try:
            role_enum = UserRole(role)
        except ValueError:
            if audit:
                audit.log_system_error(
                    'user_create_failed',
                    'Invalid role selected',
                    {
                        'net_id': net_id,
                        'invalid_role': role,
                        'valid_roles': [r.value for r in UserRole]
                    },
                    error_category='validation'
                )
            flash("Invalid role selected.", "danger")
            return redirect(url_for('users.user_management'))

        # Generate secure temporary password
        temp_password = secrets.token_urlsafe(12)
        hashed_password = generate_password_hash(temp_password)

        # Create new user with all required fields
        new_user = User(
            net_id=net_id,
            password_hash=hashed_password,
            role=role_enum,
            added_at=datetime.now(timezone.utc)
        )

        # Save user to database
        db.session.add(new_user)
        db.session.commit()

        # Audit successful user creation
        if audit:
            audit._log_enhanced_event(
                logging.INFO,
                'USER_CREATE',
                {
                    "username": net_id,                      # New user's username/net_id
                    "role": role_enum.value,                 # Role assigned
                    "created_user_id": new_user.id,         # Database ID
                    "temp_password_generated": True         # Temporary password created
                },
                table='users',
                record_id=new_user.id
            )

        flash(f"User {net_id} added. Temporary password: {temp_password}", "success")

    except Exception as e:
        # Handle any database or other errors
        db.session.rollback()
        if audit:
            audit.log_system_error(
                'user_create_exception',
                str(e),
                {
                    'net_id': net_id if 'net_id' in locals() else 'unknown',
                    'role': role if 'role' in locals() else 'unknown'
                },
                error_category='database'
            )
        flash(f"Error adding user: {str(e)}", "danger")

    return redirect(url_for('users.user_management'))


@users_bp.route('/edit/user/<int:user_id>', methods=['POST'])
@role_required('admin')
def update_user(user_id):
    """
    Update an existing user's role and token.
    
    This route allows administrators to modify user roles and tokens.
    It includes validation of the user's existence and the new values,
    with comprehensive audit logging of all changes.
    
    Args:
        user_id: Database ID of the user to update
    
    Form Parameters:
        token: New API authentication token (minimum 32 characters)
        role: New user role (admin, editor, viewer)
    
    Returns:
        Redirect to user management page with success/error message
    """
    audit = get_audit_logger()
    
    try:
        # Retrieve user from database
        user = db.session.get(User, user_id)    
        if not user:
            if audit:
                audit.log_system_error(
                    'user_update_failed',
                    'User not found',
                    {'user_id': user_id},
                    error_category='validation'
                )
            flash("User not found.", "danger")
            return redirect(url_for('users.user_management'))

        # Capture old values for audit comparison
        old_role = user.role.value if user.role else None

        # Extract form data
        role = request.form.get('role')

        # Validate and convert role to enum
        try:
            role_enum = UserRole(role)
        except ValueError:
            if audit:
                audit.log_system_error(
                    'user_update_failed',
                    'Invalid role',
                    {
                        'user_id': user_id,
                        'net_id': user.net_id,
                        'invalid_role': role,
                        'valid_roles': [r.value for r in UserRole]
                    },
                    error_category='validation'
                )
            flash("Invalid role selected.", "danger")
            return redirect(url_for('users.user_management'))

        # Update user fields (only role, token remains unchanged)
        user.role = role_enum
        db.session.commit()

        # Determine what changed for audit logging
        role_changed = old_role != role_enum.value

        # Audit successful update
        if audit:
            audit._log_enhanced_event(
                logging.INFO,
                'USER_UPDATE',
                {
                    "username": user.net_id,                             # User being updated
                    "old_values": {"role": old_role},                    # Previous state
                    "new_values": {"role": role_enum.value},             # New state
                    "role_changed": role_changed,                        # Was role modified?
                    "token_updated": False                               # Token is read-only
                },
                table='users',
                record_id=user.id
            )

        flash(f"User {user.net_id} updated successfully.", "success")

    except Exception as e:
        # Handle any database or other errors
        db.session.rollback()
        if audit:
            audit.log_system_error(
                'user_update_exception',
                str(e),
                {'user_id': user_id},
                error_category='database'
            )
        flash(f"Error updating user: {str(e)}", "danger")

    return redirect(url_for('users.user_management'))


@users_bp.route('/remove-user/<int:user_id>', methods=['POST'])
@role_required('admin')
def revoke_user(user_id):
    """
    Revoke (deactivate) a user account.
    
    This route deactivates a user account by setting the active flag to False.
    The user remains in the database but cannot log in or access the system.
    This is a soft delete that preserves audit trails.
    
    Args:
        user_id: Database ID of the user to revoke
    
    Returns:
        Redirect to user management page with success/error message
    """
    audit = get_audit_logger()
    
    try:
        # Retrieve user from database
        user = db.session.get(User, user_id)    
        if not user:
            if audit:
                audit.log_system_error(
                    'user_revoke_failed',
                    'User not found',
                    {'user_id': user_id},
                    error_category='validation'
                )
            flash("User not found.", "danger")
            return redirect(url_for('users.user_management'))

        # Check if user is already inactive
        if not user.active:
            if audit:
                audit._log_enhanced_event(
                    logging.WARNING,
                    'USER_REVOKE_ATTEMPT',
                    {
                        'user_net_id': user.net_id,
                        'current_status': 'already_inactive',
                        'attempted_by_admin': session.get('user_id', 'unknown')
                    },
                    table='users',
                    record_id=user.id
                )
            flash("User is already inactive.", "info")
            return redirect(url_for('users.user_management'))

        # Deactivate the user
        was_active = user.active
        user.active = False
        db.session.commit()

        # Audit successful user revocation
        if audit:
            audit._log_enhanced_event(
                logging.WARNING,
                'USER_REVOKED',
                {
                    "net_id": user.net_id,                               # Username being revoked
                    "role": user.role.value if user.role else 'unknown', # User's role
                    "was_active": was_active,                            # Previous active state
                    "revocation_reason": "manual_admin_action"           # Reason for revocation
                },
                table='users',
                record_id=user.id
            )

        flash(f"User {user.net_id} revoked.", "warning")

    except Exception as e:
        # Handle any database or other errors
        db.session.rollback()
        if audit:
            audit.log_system_error(
                'user_revoke_exception',
                str(e),
                {'user_id': user_id},
                error_category='database'
            )
        flash(f"Error revoking user: {str(e)}", "danger")

    return redirect(url_for('users.user_management'))


@users_bp.route('/reinstate-user/<int:user_id>', methods=['POST'])
@role_required('admin')
def reinstate_user(user_id):
    """
    Reinstate (reactivate) a previously revoked user account.
    
    This route reactivates a user account by setting the active flag to True.
    The user can then log in and access the system again with their existing
    credentials and permissions.
    
    Args:
        user_id: Database ID of the user to reinstate
    
    Returns:
        Redirect to user management page with success/error message
    """
    audit = get_audit_logger()
    
    try:
        # Retrieve user from database
        user = db.session.get(User, user_id)    
        if not user:
            if audit:
                audit.log_system_error(
                    'user_reinstate_failed',
                    'User not found',
                    {'user_id': user_id},
                    error_category='validation'
                )
            flash("User not found.", "danger")
            return redirect(url_for('users.user_management'))

        # Check if user is already active
        if user.active:
            if audit:
                audit._log_enhanced_event(
                    logging.INFO,
                    'USER_REINSTATE_ATTEMPT',
                    {
                        'user_net_id': user.net_id,
                        'current_status': 'already_active',
                        'attempted_by_admin': session.get('user_id', 'unknown')
                    },
                    table='users',
                    record_id=user.id
                )
            flash("User is already active.", "info")
        else:
            # Reactivate the user
            user.active = True
            db.session.commit()

            # Audit successful user reinstatement
            if audit:
                audit._log_enhanced_event(
                    logging.INFO,
                    'USER_REINSTATED',
                    {
                        "net_id": user.net_id,                           # Username being reinstated
                        "role": user.role.value if user.role else 'unknown', # User's role
                        "reinstatement_reason": "manual_admin_action"    # Reason for reinstatement
                    },
                    table='users',
                    record_id=user.id
                )

            flash(f"User {user.net_id} reinstated.", "success")

    except Exception as e:
        # Handle any database or other errors
        db.session.rollback()
        if audit:
            audit.log_system_error(
                'user_reinstate_exception',
                str(e),
                {'user_id': user_id},
                error_category='database'
            )
        flash(f"Error reinstating user: {str(e)}", "danger")

    return redirect(url_for('users.user_management'))