import logging
import hashlib
import jwt
from functools import wraps
from flask import (
    Blueprint, flash, request, jsonify, render_template,
    session, redirect, url_for, abort
)
from werkzeug.security import generate_password_hash, check_password_hash

from init_db import db
from models import User, UserRole, UserToken
from config import Config
from logging_config.audit_logging import get_audit_logger


auth_bp = Blueprint('auth', __name__)

# ----------------------
# Utility Functions
# ----------------------

def get_user_permissions(user_role):
    """
    Get user permissions based on their role.
    
    Args:
        user_role (UserRole): The user's role enum value
        
    Returns:
        dict: Dictionary containing permission flags for the user role
    """
    default_permissions = {
        'can_create': False,
        'can_update': False,
        'can_delete': False,
        'can_view': True,
        'can_access_users': False,
        'can_bulk_delete': False,
        'can_upload_csv': False
    }

    if user_role == UserRole.ADMIN:
        default_permissions.update({
            'can_create': True,
            'can_update': True,
            'can_delete': True,
            'can_access_users': True,
            'can_bulk_delete': True,
            'can_upload_csv': True
        })
    elif user_role == UserRole.EDITOR:
        default_permissions.update({
            'can_create': True,
            'can_update': True,
            'can_delete': True,
            'can_bulk_delete': True,
            'can_upload_csv': True
        })

    return default_permissions


def require_permission(permission_name):
    """
    Decorator to require a specific permission for route access.
    
    Args:
        permission_name (str): Name of the permission to check
        
    Returns:
        function: Decorated function that checks permissions
    """
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            role = session.get('role') or getattr(request, 'token_payload', {}).get('role')
            if not role:
                abort(401)

            try:
                user_role = UserRole(role)
            except ValueError:
                abort(401)

            permissions = get_user_permissions(user_role)
            if not permissions.get(permission_name):
                abort(403)

            return f(*args, **kwargs)
        return wrapper
    return decorator


def role_required(*roles):
    """
    Decorator to require specific user roles for route access.
    
    Args:
        *roles (str): Variable number of role names that are allowed
        
    Returns:
        function: Decorated function that checks role permissions
    """
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            payload = getattr(request, 'token_payload', {})
            role = payload.get('role')
            if role:
                if role not in roles:
                    return jsonify({'error': 'Insufficient permissions'}), 403
                return f(*args, **kwargs)

            if 'user_id' not in session:
                if request.is_json or request.path.startswith('/api/'):
                    return jsonify({'error': 'Authentication required'}), 401
                return redirect(url_for('auth.login_page'))

            user = User.query.get(session['user_id'])
            if not user or not user.active:
                session.clear()
                return jsonify({'error': 'User not found or inactive'}), 401

            if user.role.value not in roles:
                if request.is_json or request.path.startswith('/api/'):
                    return jsonify({'error': 'Insufficient permissions'}), 403
                else:
                    return redirect(url_for('auth.login_page'))

            session['current_user'] = {
                'id': user.id,
                'net_id': user.net_id,
                'role': user.role.value
            }
            return f(*args, **kwargs)
        return wrapper
    return decorator


def token_required(*allowed_roles):
    """
    Decorator to require valid JWT token for API access.
    
    Args:
        *allowed_roles (str): Variable number of role names that are allowed
        
    Returns:
        function: Decorated function that validates JWT tokens
    """
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            audit = get_audit_logger()
            token = request.headers.get('Authorization', '').replace('Bearer ', '')

            if token:
                try:
                    payload = jwt.decode(token, Config.JWT_SECRET, algorithms=[Config.JWT_ALGORITHM])
                    user_id, role = str(payload.get('sub')), payload.get('role')

                    if not user_id or not role:
                        raise jwt.InvalidTokenError('Malformed token')

                    if allowed_roles and role not in allowed_roles:
                        return jsonify({'error': 'Insufficient token role permissions'}), 403

                    hashed = hashlib.sha256(token.encode()).hexdigest()
                    token_entry = UserToken.query.filter_by(token=hashed, revoked=False).first()

                    if not token_entry or str(token_entry.user_id) != str(user_id):
                        raise jwt.InvalidTokenError('Invalid or revoked token')

                    request.token_user = token_entry.user
                    request.token_payload = payload
                    return f(*args, **kwargs)

                except jwt.ExpiredSignatureError:
                    return jsonify({'error': 'Token expired'}), 401
                except jwt.InvalidTokenError:
                    return jsonify({'error': 'Invalid token'}), 401

            if 'user_id' in session:
                return f(*args, **kwargs)

            return jsonify({'error': 'Authentication required'}), 401
        return wrapper
    return decorator


def require_combined_authenticated(*allowed_roles):
    """
    Decorator that supports both session-based and JWT token authentication.
    
    Args:
        *allowed_roles (str): Variable number of role names that are allowed
        
    Returns:
        function: Decorated function that supports dual authentication
    """
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            audit = get_audit_logger()
            token = request.headers.get('Authorization', '').replace('Bearer ', '')

            if token:
                try:
                    payload = jwt.decode(token, Config.JWT_SECRET, algorithms=[Config.JWT_ALGORITHM])
                    user_id, role = str(payload.get('sub')), payload.get('role')

                    if not user_id or not role or (allowed_roles and role not in allowed_roles):
                        return jsonify({'error': 'Invalid token or role'}), 403

                    hashed = hashlib.sha256(token.encode()).hexdigest()
                    token_entry = UserToken.query.filter_by(token=hashed, revoked=False).first()

                    if not token_entry or str(token_entry.user_id) != str(user_id):
                        return jsonify({'error': 'Invalid or revoked token'}), 401

                    request.token_user = token_entry.user
                    request.token_payload = payload
                    return f(*args, **kwargs)

                except jwt.ExpiredSignatureError:
                    return jsonify({'error': 'Token expired'}), 401
                except jwt.InvalidTokenError:
                    return jsonify({'error': 'Invalid token'}), 401

            if 'user_id' in session:
                user = User.query.get(session['user_id'])
                if not user or not user.active:
                    session.clear()
                    if request.is_json or request.path.startswith('/api/'):
                        return jsonify({'error': 'Inactive or missing user'}), 401
                    else:
                        return redirect(url_for('auth.login_page'))
                if allowed_roles and user.role.value not in allowed_roles:
                    if request.is_json or request.path.startswith('/api/'):
                        return jsonify({'error': 'Insufficient permissions'}), 403
                    else:
                        return redirect(url_for('auth.login_page'))
                return f(*args, **kwargs)

            # Check if this is an API request or web interface request
            if request.is_json or request.path.startswith('/api/'):
                return jsonify({'error': 'Authentication required'}), 401
            else:
                return redirect(url_for('auth.login_page'))
        return wrapper
    return decorator


def require_authenticated():
    """
    Convenience decorator that requires any authenticated user (admin, editor, or viewer).
    
    Returns:
        function: Decorated function that requires authentication
    """
    return role_required('admin', 'editor', 'viewer')

# ----------------------
# Auth Routes
# ----------------------

@auth_bp.route('/', methods=['GET'])
def login_page():
    """
    Render the login page.
    
    Returns:
        str: Rendered login page HTML
    """
    return render_template('auth.html')


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    """
    Handle user login with session management and audit logging.
    
    GET: Render login page
    POST: Authenticate user credentials and create session
    
    Returns:
        str: Rendered login page or redirect to dashboard
    """
    audit = get_audit_logger()

    if request.method == 'POST':
        net_id = request.form.get('net_id', '').strip()
        password = request.form.get('password', '')

        if not net_id or not password:
            audit.log_login_failure(net_id or 'unknown', 'missing_credentials')
            flash('NetID and password are required.', 'error')
            return render_template('auth.html', net_id=net_id, show_reset_form=False)

        user = User.query.filter_by(net_id=net_id, active=True).first()
        if not user or not check_password_hash(user.password_hash, password):
            audit.log_login_failure(net_id, 'invalid_credentials', user.role.value if user else None)
            flash('Invalid credentials.', 'error')
            return render_template('auth.html', net_id=net_id, show_reset_form=False)

        if user.needs_password_reset:
            audit.log_login_failure(net_id, 'password_reset_required', user.role.value)
            flash('You must reset your password before logging in.', 'info')
            return render_template('auth.html', net_id=net_id, show_reset_form=True)

        session.clear()
        session['user_id'] = user.id
        session['net_id'] = user.net_id
        session['role'] = user.role.value
        session.permanent = True

        audit.log_login_success(user.net_id, user.id, user.role.value)
        flash('Login successful!', 'success')
        return redirect(url_for('dashboard.home'))

    return render_template('auth.html', show_reset_form=False)


@auth_bp.route('/register', methods=['POST'])
def register():
    """
    Handle user registration and password reset functionality.
    
    This endpoint serves dual purposes:
    1. Register new users (if user doesn't exist)
    2. Reset passwords for existing users with needs_password_reset flag
    
    Returns:
        str: Rendered login page or redirect
    """
    audit = get_audit_logger()

    net_id = request.form.get('net_id', '').strip()
    password = request.form.get('password', '')
    confirm_password = request.form.get('confirm_password', '')

    if not password or not confirm_password:
        audit.log_system_error('password_reset_failed', 'Missing password fields', {'net_id': net_id}, error_category='validation')
        flash('Both password fields are required.', 'error')
        return render_template('auth.html', net_id=net_id, show_reset_form=True)

    if password != confirm_password:
        audit.log_system_error('password_reset_failed', 'Password mismatch', {'net_id': net_id}, error_category='validation')
        flash('Passwords do not match.', 'error')
        return render_template('auth.html', net_id=net_id, show_reset_form=True)

    user = User.query.filter_by(net_id=net_id).first()
    if not user:
        audit.log_system_error('password_reset_failed', 'User not found', {'net_id': net_id}, error_category='validation')
        flash('User not found.', 'error')
        return render_template('auth.html', show_reset_form=False)

    if not user.needs_password_reset:
        audit.log_system_error('password_reset_failed', 'Password reset already completed', {'net_id': net_id, 'user_id': user.id}, error_category='validation')
        flash('Password reset already completed.', 'info')
        return redirect(url_for('auth.login'))

    user.password_hash = generate_password_hash(password)
    user.needs_password_reset = False

    try:
        db.session.commit()
        audit._log_enhanced_event(logging.INFO, 'PASSWORD_RESET_SUCCESS', {
            'net_id': net_id,
            'user_id': user.id,
            'user_role': user.role.value if user.role else 'unknown'
        }, table='users', record_id=user.id)

        flash('Password reset complete. You may now log in.', 'success')
        return redirect(url_for('auth.login'))

    except Exception as e:
        db.session.rollback()
        audit.log_system_error('password_reset_exception', str(e), {'net_id': net_id, 'user_id': user.id}, error_category='database')
        flash('An error occurred. Please try again.', 'error')
        return render_template('auth.html', net_id=net_id, show_reset_form=True)


@auth_bp.route('/logout', methods=['POST'])
def logout():
    """
    Handle user logout with session cleanup and audit logging.
    
    Returns:
        dict: JSON response confirming logout
    """
    audit = get_audit_logger()
    user_id = session.get('user_id')

    if user_id:
        audit.log_logout(user_id)

    session.clear()
    return jsonify({'message': 'Logged out successfully'})


@auth_bp.route('/status', methods=['GET'])
def auth_status():
    """
    Get current authentication status for the user.
    
    Returns:
        dict: JSON response with authentication status and user info
    """
    return jsonify({
        'authenticated': 'user_id' in session,
        'user_id': session.get('user_id'),
        'net_id': session.get('net_id'),
        'role': session.get('role')
    })
