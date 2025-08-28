"""
Token Management Routes

This module provides comprehensive token management functionality including:
- JWT token creation and storage
- Token listing and search capabilities
- Token revocation and reassignment
- Role-based access control for token operations
- Comprehensive audit logging for security compliance

The token system uses JWT (JSON Web Tokens) for API authentication
and stores hashed versions in the database for security.
"""

from flask import Blueprint, request, render_template, redirect, url_for, flash, session
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
import hashlib
import jwt

from models import UserToken, User, UserRole
from init_db import db
from config import Config
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload
from logging_config.audit_logging import get_audit_logger
from api.auth.routes import require_authenticated, role_required

# Create blueprint for token management routes
tokens_bp = Blueprint('tokens_bp', __name__, url_prefix='/tokens')

# Load JWT configuration from application config
JWT_SECRET = Config.JWT_SECRET
JWT_ALGORITHM = Config.JWT_ALGORITHM

@tokens_bp.route('/', methods=['GET', 'POST'])
@require_authenticated()
def token_manager():
    """
    Main token management interface for creating and listing tokens.
    
    This route handles both GET (display) and POST (create) requests.
    For POST requests, it creates new JWT tokens with proper validation
    and security measures. For GET requests, it displays existing tokens
    with filtering and pagination capabilities.
    
    Form Parameters (POST):
        token_name: Human-readable name for the token
        user_role: Role to assign token to (admin only)
    
    Query Parameters (GET):
        search: Search tokens by name
        role: Filter by user role
        page: Page number for pagination
        sort: Sort field (created_at, token_name, etc.)
        order: Sort order (asc, desc)
    
    Returns:
        Rendered template with token management interface
    """
    audit = get_audit_logger()
    current_user = User.query.get(session.get("user_id"))

    # Handle token creation (POST request)
    if request.method == 'POST':
        # Extract form data
        token_name = request.form.get("token_name")
        user_role = request.form.get("user_role")

        # Validate token name is provided
        if not token_name:
            if audit:
                audit.log_token_create_failed(token_name, 'missing_token_name', {'current_user_id': current_user.id if current_user else None})
            flash("Token name is required.", "danger")
            return redirect(url_for("tokens_bp.token_manager"))

        # Ensure user is authenticated
        if not current_user:
            if audit:
                audit.log_token_create_failed(token_name, 'unauthorized_access', {'session_user_id': session.get("user_id")})
            flash("Unauthorized access", "danger")
            return redirect(url_for("auth.logout"))

        # Handle role-based token assignment
        role_enum = None  # Initialize role_enum variable
        if current_user.role == UserRole.ADMIN:
            # Admins can create tokens for any role, but the token should be associated with the current user
            # unless they specifically want to create it for another user
            if user_role:
                try:
                    role_enum = UserRole(user_role)
                except ValueError:
                    if audit:
                        audit.log_token_create_failed(token_name, 'invalid_role', {
                            'attempted_role': user_role,
                            'current_user_id': current_user.id,
                            'current_user_role': current_user.role.value
                        })
                    flash("Invalid user role.", "danger")
                    return redirect(url_for("tokens_bp.token_manager"))

                # For admin users, create the token for themselves but with the specified role
                # This ensures the token is associated with the correct user
                user = current_user
            else:
                # If no role specified, use current user
                user = current_user
        else:
            # Non-admins can only create tokens for themselves
            user = current_user

        # Check for duplicate token names for the same user
        existing = UserToken.query.filter_by(token_name=token_name, user_id=user.id).first()
        if existing and not existing.revoked:
            if audit:
                audit.log_token_create_failed(token_name, 'token_name_exists', {
                    'target_user_id': user.id,
                    'existing_token_id': existing.id,
                    'current_user_id': current_user.id
                })
            flash("Token name already in use by this user.", "danger")
            return redirect(url_for("tokens_bp.token_manager"))

        # Create JWT payload with user information
        payload = {
            "sub": str(user.id),  # Subject (user ID) - always the current user
            "role": role_enum.value if current_user.role == UserRole.ADMIN and user_role else user.role.value,  # Use specified role for admin, otherwise user's role
            "iat": int(datetime.now(timezone.utc).timestamp())  # Issued at timestamp
        }

        # Encode JWT token
        raw_token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
        raw_token = raw_token.decode('utf-8') if isinstance(raw_token, bytes) else raw_token

        # Hash token for secure storage and create preview for display
        hashed_token = hashlib.sha256(raw_token.encode()).hexdigest()
        preview = raw_token[-8:]  # Last 8 characters for display

        # Save token to database
        try:
            # Create new token record
            token = UserToken()
            token.token_name = token_name
            token.token = hashed_token  # Store hashed version for security
            token.token_preview = preview
            token.user_id = user.id
            db.session.add(token)
            db.session.commit()

            # Log successful token creation
            if audit:
                audit.log_token_create(
                    token_name=token_name,
                    target_user_id=user.id,
                    target_user_role=role_enum.value if role_enum else user.role.value,
                    record_id=token.id,
                    token_preview=preview
                )

            # Display the raw token to the user (they need to save it)
            flash(f"Token created! Save it now: {raw_token}", "success")
        except IntegrityError:
            # Handle database constraint violations
            db.session.rollback()
            if audit:
                audit.log_token_create_failed(token_name, 'database_integrity_error', {
                    'target_user_id': user.id,
                    'current_user_id': current_user.id
                })
            flash("Failed to create token due to DB error.", "danger")

        return redirect(url_for("tokens_bp.token_manager"))

    # Handle token listing (GET request)
    # Extract query parameters for filtering and pagination
    search = (request.args.get("search") or "").strip()
    role_str = (request.args.get("role") or "").strip()
    page = request.args.get("page", 1, type=int)
    sort = request.args.get("sort", "created_at")
    order = request.args.get("order", "desc")
    limit = request.args.get("limit", 10, type=int)

    # Ensure user is authenticated for viewing
    if not current_user:
        flash("Unauthorized access", "danger")
        return redirect(url_for("auth.logout"))

    # Build base query to get tokens with user information
    query = db.session.query(UserToken, User).join(User, User.id == UserToken.user_id)

    # Apply role-based access control
    if current_user.role != UserRole.ADMIN:
        # Non-admins can only see their own tokens
        query = query.filter(UserToken.user_id == current_user.id)

    # Apply search filter on token name
    if search:
        query = query.filter(UserToken.token_name.ilike(f"%{search}%"))

    # Apply role filter if specified
    if role_str:
        try:
            role_enum = UserRole[role_str.upper()]
            query = query.filter(User.role == role_enum)
        except KeyError:
            flash("Invalid role filter", "warning")

    """
    Handle sorting
    """
    sort_column_map = {
        "id": UserToken.id,
        "token_name": UserToken.token_name,
        "role": User.role,
        "revoked": UserToken.revoked,
        "created_at": UserToken.created_at,
        "owner": User.net_id,
    }
    sort_column = sort_column_map.get(sort, UserToken.created_at)
    query = query.order_by(sort_column.asc() if order == "asc" else sort_column.desc())

    """
    Paginate results
    """
    pagination = query.paginate(page=page, per_page=limit, error_out=False)

    """
    Convert created_at to local time for display
    """
    EASTERN = ZoneInfo("America/New_York")
    tokens_with_local_time = [{
        "token": token,
        "user": user,
        "created_at_local": token.created_at.astimezone(EASTERN) if token.created_at else None
    } for token, user in pagination.items]

    """
    Render tokens in template
    """
    return render_template("tokens.html",
        tokens=tokens_with_local_time,
        page=pagination.page,
        total_pages=pagination.pages,
        sort=sort,
        order=order,
        limit=limit
    )

"""
Route to revoke or reinstate token (admin only)
"""
@tokens_bp.route("/<int:token_id>/revoke", methods=["POST"])
@role_required('admin')
def toggle_token_revoke(token_id):
    audit = get_audit_logger()
    token = UserToken.query.get(token_id)

    if not token:
        if audit:
            audit.log_token_revoke_failed(token_id, 'token_not_found')
        flash("Token not found.", "danger")
        return redirect(url_for("tokens_bp.token_manager"))

    should_revoke = request.form.get("revoked") == "1"
    token.revoked = should_revoke
    db.session.commit()

    if audit:
        audit.log_token_revoke(
            token_id=token.id,
            token_name=token.token_name,
            target_user_id=token.user_id,
            revoked_status=should_revoke,
            reason='manual_admin_action'
        )

    flash(f"Token '{token.token_name}' {'revoked' if should_revoke else 'reinstated'}.", "success")
    return redirect(url_for("tokens_bp.token_manager"))

"""
Route to reassign token to a different user (admin only)
"""
@tokens_bp.route('/<int:token_id>/reassign', methods=['POST'])
@role_required('admin')
def reassign_token_owner(token_id):
    audit = get_audit_logger()
    new_net_id = request.form.get('new_net_id', '').strip()

    if not new_net_id:
        if audit:
            audit.log_system_error('token_reassign_failed', 'NetID is required', {'token_id': token_id}, error_category='validation')
        flash("NetID is required to reassign owner.", "danger")
        return redirect(url_for('tokens_bp.token_manager'))

    token = UserToken.query.get(token_id)
    if not token:
        if audit:
            audit.log_system_error('token_reassign_failed', 'Token not found', {'token_id': token_id, 'new_net_id': new_net_id}, error_category='validation')
        flash("Token not found.", "danger")
        return redirect(url_for('tokens_bp.token_manager'))

    new_user = User.query.filter_by(net_id=new_net_id).first()
    if not new_user:
        if audit:
            audit.log_system_error('token_reassign_failed', 'User not found', {
                'token_id': token_id,
                'token_name': token.token_name,
                'requested_net_id': new_net_id
            }, error_category='validation')
        flash("No user found with that NetID.", "danger")
        return redirect(url_for('tokens_bp.token_manager'))

    old_user_id = token.user_id
    token.user_id = new_user.id
    db.session.commit()

    if audit:
        audit.log_token_update(
            token_id=token.id,
            token_name=token.token_name,
            old_user_id=old_user_id,
            new_user_id=new_user.id,
            new_user_net_id=new_net_id
        )

    flash(f"Token owner reassigned to {new_net_id}.", "success")
    return redirect(url_for('tokens_bp.token_manager'))

"""
Route to delete a token (admin only)
"""
@tokens_bp.route("/<int:token_id>/delete", methods=["POST"])
@role_required('admin')
def delete_token(token_id):
    audit = get_audit_logger()
    token = UserToken.query.get(token_id)

    if not token:
        if audit:
            audit.log_system_error('token_delete_failed', 'Token not found', {'token_id': token_id}, error_category='validation')
        flash("Token not found.", "danger")
        return redirect(url_for("tokens_bp.token_manager"))

    token_name = token.token_name
    target_user_id = token.user_id

    try:
        db.session.delete(token)
        db.session.commit()

        if audit:
            audit.log_token_delete(token_id=token_id, token_name=token_name, target_user_id=target_user_id)

        flash(f"Token '{token_name}' deleted.", "success")
    except Exception as e:
        db.session.rollback()
        if audit:
            audit.log_system_error('token_delete_exception', str(e), {
                'token_id': token_id,
                'token_name': token_name,
                'target_user_id': target_user_id
            }, error_category='database')
        flash("Failed to delete token.", "danger")

    return redirect(url_for("tokens_bp.token_manager"))
