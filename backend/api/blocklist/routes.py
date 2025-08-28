import os
import sys
import csv
import math
import time
import ipaddress
import logging
from io import StringIO
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from urllib.parse import quote_plus
from flask import Blueprint, render_template, request, redirect, jsonify, session, flash, abort
from sqlalchemy import text, cast, String, asc, desc, or_
from models import Blocklist, User, Safelist, BlockHistory
from api.sdn.routes import sdn_block, sdn_unblock
from logging_config.audit_logging import get_audit_logger
from api.auth.routes import (
    require_combined_authenticated,
    require_permission,
    get_user_permissions,
    role_required,
    UserRole
)

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))
from init_db import db

blocklist_bp = Blueprint('blocklist', __name__, template_folder='templates')

def sync_block_history_sequence():
    """
    Synchronizes the PostgreSQL sequence for block_history table ID column.
    Ensures the sequence value is properly set after manual insertions.
    """
    db.session.execute(text("""
        SELECT setval(
            pg_get_serial_sequence('block_history', 'id'),
            (SELECT COALESCE(MAX(id), 0) FROM block_history) + 1,
            false
        )
    """))

def check_subnet_overlap(new_ip_str, existing_entries):
    """
    Check if a new IP/subnet overlaps with any existing entries.
    
    Args:
        new_ip_str (str): The new IP address or subnet to check
        existing_entries (list): List of existing IP entries to check against
        
    Returns:
        bool: True if there's an overlap, False otherwise
    """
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

def detect_safelist_conflicts(ip_address):
    """
    Detect conflicts between a new IP and existing safelist entries.
    
    Args:
        ip_address (str): The IP address to check for conflicts
        
    Returns:
        list: List of conflicting entries with details including exact matches and overlaps
    """
    conflicting_entries = []
    
    exact_match = Safelist.query.filter_by(ip_address=ip_address).first()
    if exact_match:
        conflicting_entries.append({
            'id': exact_match.id,
            'ip_address': exact_match.ip_address,
            'comment': exact_match.comment,
            'added_at': exact_match.added_at.isoformat() if exact_match.added_at else None,
            'expires_at': exact_match.expires_at.isoformat() if exact_match.expires_at else None,
            'type': 'exact'
        })

    if check_subnet_overlap(ip_address, Safelist.query.all()):
        for entry in Safelist.query.all():
            try:
                new_network = ipaddress.ip_network(ip_address, strict=False)
                existing_network = ipaddress.ip_network(entry.ip_address, strict=False)
                if new_network.overlaps(existing_network) and entry.id not in [e['id'] for e in conflicting_entries]:
                    conflicting_entries.append({
                        'id': entry.id,
                        'ip_address': entry.ip_address,
                        'comment': entry.comment,
                        'added_at': entry.added_at.isoformat() if entry.added_at else None,
                        'expires_at': entry.expires_at.isoformat() if entry.expires_at else None,
                        'type': 'overlap'
                    })
            except ValueError:
                continue
                
    return conflicting_entries

@blocklist_bp.route("/", methods=["GET", "POST"])
@require_combined_authenticated('admin', 'editor', 'viewer')
def home():
    """
    Main blocklist route handler - displays blocklist entries and handles new IP additions.
    
    GET: Renders the blocklist table with search, sort, and pagination functionality
    POST: Adds new IP addresses to the blocklist with various duration options
    
    Features:
    - Pagination and sorting
    - Search functionality
    - Bulk operations
    - Conflict detection with safelist
    - SDN integration
    - Comprehensive audit logging
    
    Returns:
        str: Rendered blocklist page with data
    """
    local_tz = ZoneInfo("America/New_York")
    user_role = session.get("role") or (request.token_payload.get("role") if hasattr(request, "token_payload") else None)
    user_id = session.get("user_id") or (request.token_payload.get("sub") if hasattr(request, "token_payload") else None)
    permissions = get_user_permissions(UserRole(user_role))
    audit = get_audit_logger()

    # ---------- POST: Add Entry ----------
    if request.method == "POST":
        is_api = request.is_json or request.headers.get("Authorization", "").startswith("Bearer ")

        if not permissions['can_create']:
            if audit:
                audit.log_access_denied('blocklist_create', 'can_create', user_role)
            if is_api:
                return jsonify({"error": "Insufficient permissions"}), 403
            else:
                abort(403)

        try:
            data = request.get_json() if request.is_json else request.form
            ip_address = data.get("ip_address", "").strip()
            add_method = data.get("add_method", "").strip()
            comment = data.get("comment", "").strip()
            time_added_str = data.get("time_added")

            now = datetime.now(local_tz)
            time_added = now if not time_added_str else datetime.strptime(time_added_str, "%Y-%m-%dT%H:%M").replace(tzinfo=local_tz)

            if not ip_address:
                msg = "IP address is required"
                if audit:
                    audit.log_system_error("blocklist_create_failed", msg, {"form_data": dict(data)}, "validation")
                if is_api:
                    return jsonify({"error": msg}), 400
                else:
                    flash(msg, "danger")
                    return redirect("/blocklist")

            try:
                ipaddress.ip_network(ip_address, strict=False)
            except ValueError:
                msg = "Invalid IP"
                if audit:
                    audit.log_system_error("blocklist_create_failed", msg, {"ip_address": ip_address}, "validation")
                if is_api:
                    return jsonify({"error": msg}), 400
                else:
                    flash(msg, "danger")
                    return redirect("/blocklist")

            # Calculate expiration time based on add method
            if add_method == "block_forever":
                duration = timedelta(days=90 * 365)
                expires_at = time_added + duration
            elif add_method == "date":
                time_unblocked = data.get("time_unblocked")
                if not time_unblocked:
                    msg = "Unblock time required"
                    if audit:
                        audit.log_system_error("blocklist_create_failed", msg, {"ip_address": ip_address}, "validation")
                    if is_api:
                        return jsonify({"error": msg}), 400
                    else:
                        flash(msg, "danger")
                        return redirect("/blocklist")
                expires_at = datetime.strptime(time_unblocked, "%Y-%m-%dT%H:%M").replace(tzinfo=local_tz)
                duration = expires_at - time_added
                if duration.total_seconds() < 3600:
                    msg = "Duration must be at least 1 hour"
                    if audit:
                        audit.log_system_error("blocklist_create_failed", msg, {"ip_address": ip_address}, "validation")
                    if is_api:
                        return jsonify({"error": msg}), 400
                    else:
                        flash(msg, "danger")
                        return redirect("/blocklist")
            elif add_method == "duration":
                try:
                    hours = int(data.get("duration", 24))
                    if hours < 1:
                        raise ValueError()
                    duration = timedelta(hours=hours)
                    expires_at = time_added + duration
                except:
                    msg = "Invalid duration"
                    if audit:
                        audit.log_system_error("blocklist_create_failed", msg, {"ip_address": ip_address}, "validation")
                    if is_api:
                        return jsonify({"error": msg}), 400
                    else:
                        flash(msg, "danger")
                        return redirect("/blocklist")
            else:
                msg = "Invalid add method"
                if audit:
                    audit.log_system_error("blocklist_create_failed", msg, {"ip_address": ip_address}, "validation")
                if is_api:
                    return jsonify({"error": msg}), 400
                else:
                    flash(msg, "danger")
                    return redirect("/blocklist")

            # Check for safelist conflicts FIRST (before checking existing blocklist)
            conflicting_entries = detect_safelist_conflicts(ip_address)
            if conflicting_entries:
                msg = f"IP conflicts with {len(conflicting_entries)} safelist entr{'y' if len(conflicting_entries) == 1 else 'ies'}"
                if audit:
                    audit.log_system_error("blocklist_create_failed", msg, {"ip_address": ip_address, "conflicts": len(conflicting_entries)}, "security")
                if is_api:
                    return jsonify({"error": msg}), 409
                else:
                    flash(msg, "danger")
                    return redirect("/blocklist")

            # Check if IP already exists in blocklist
            existing = Blocklist.query.filter_by(ip_address=ip_address).first()
            if existing:
                # Add to block history and update existing entry
                db.session.add(BlockHistory(
                    ip_address=existing.ip_address,
                    created_by=existing.created_by,
                    comment=existing.comment,
                    added_at=existing.added_at,
                    unblocked_at=existing.expires_at
                ))
                sync_block_history_sequence()

                new_final_expires = max(existing.expires_at.replace(tzinfo=local_tz), expires_at)
                new_duration = new_final_expires - now

                old_values = {
                    'blocks_count': existing.blocks_count,
                    'expires_at': existing.expires_at.isoformat() if existing.expires_at else None,
                    'comment': existing.comment,
                    'duration_hours': existing.duration.total_seconds() / 3600 if existing.duration else None
                }

                existing.expires_at = new_final_expires.replace(tzinfo=None)
                existing.duration = new_duration
                existing.comment = comment
                existing.added_at = time_added.replace(tzinfo=None)
                existing.blocks_count += 1
                # Attempt SDN blocking (failures are non-critical)
                try:
                    sdn_block(existing.ip_address, remark=comment)
                except Exception as sdn_error:
                    print(f"SDN block failed (continuing anyway): {sdn_error}")
                db.session.commit()

                if audit:
                    audit.log_blocklist_update(
                        record_id=existing.id,
                        ip_address=existing.ip_address,
                        old_values=old_values,
                        new_values={
                            'blocks_count': existing.blocks_count,
                            'expires_at': existing.expires_at.isoformat() if existing.expires_at else None,
                            'comment': existing.comment,
                            'duration_hours': existing.duration.total_seconds() / 3600 if existing.duration else None
                        },
                        method_context=add_method
                    )
                msg = "IP added successfully"
                if is_api:
                    return jsonify({"message": msg, "ip": ip_address}), 201
                else:
                    flash(msg, "success")
                    return redirect(request.path or "/blocklist")

            # Create new blocklist entry
            ip_entry = Blocklist(
                ip_address=ip_address,
                blocks_count=1,
                added_at=time_added.replace(tzinfo=None),
                expires_at=expires_at.replace(tzinfo=None),
                duration=duration,
                comment=comment,
                created_by=user_id
            )
            db.session.add(ip_entry)
            # Attempt SDN blocking (failures are non-critical)
            try:
                sdn_block(ip_entry.ip_address, remark=comment)
            except Exception as sdn_error:
                print(f"SDN block failed (continuing anyway): {sdn_error}")
            db.session.commit()

            if audit:
                audit.log_blocklist_create(
                    ip_address=ip_entry.ip_address,
                    duration_hours=duration.total_seconds() / 3600,
                    comment=ip_entry.comment,
                    record_id=ip_entry.id,
                    method_context=add_method,
                    time_added=time_added,
                    expires_at=expires_at
                )

            msg = "IP added successfully"
            if is_api:
                return jsonify({"message": msg, "ip": ip_address}), 201
            else:
                flash(msg, "success")
                return redirect(request.path or "/blocklist")

        except Exception as e:
            db.session.rollback()
            msg = f"Unexpected error: {str(e)}"
            if audit:
                audit.log_system_error("blocklist_create_exception", str(e), {"ip_address": data.get("ip_address", "unknown")}, "database")
            if is_api:
                return jsonify({"error": msg}), 500
            else:
                flash(msg, "danger")
                return redirect("/blocklist")
        
 
    # ---------- GET: Render blocklist table ----------
    try:
        search_term = request.args.get("search", "").strip()
        sort_column = request.args.get("sort", "added_at")
        sort_order = request.args.get("order", "desc")
        page = request.args.get("page", 1, type=int)
        limit = request.args.get("limit", 50, type=int)
        offset = (page - 1) * limit

        columns = {
            "ip_address": Blocklist.ip_address,
            "blocks_count": Blocklist.blocks_count,
            "added_at": Blocklist.added_at,
            "expires_at": Blocklist.expires_at,
            "comment": Blocklist.comment,
            "created_by": Blocklist.created_by,
            "duration": Blocklist.duration
        }
        sort_expr = asc(columns.get(sort_column, Blocklist.added_at)) if sort_order == "asc" else desc(columns.get(sort_column, Blocklist.added_at))

        query = Blocklist.query
        if search_term:
            query = query.filter(
                or_(
                    cast(Blocklist.ip_address, String).ilike(f"%{search_term}%"),
                    cast(Blocklist.comment, String).ilike(f"%{search_term}%"),
                    cast(Blocklist.created_by, String).ilike(f"%{search_term}%")
                )
            )

        total = query.count()
        ips = query.order_by(sort_expr).offset(offset).limit(limit).all()
        total_pages = math.ceil(total / limit)

    except Exception as e:
        print("Fetch error:", e)
        if audit:
            audit.log_system_error(
                'blocklist_fetch_failed', 
                str(e), 
                {'search_term': search_term},
                error_category='database'
            )
        ips = []
        total_pages = 1
        page = 1

    return render_template("blocklist.html",
        ips=ips,
        show_add_form=permissions['can_create'],
        show_bulk_delete=permissions['can_bulk_delete'],
        show_edit_buttons=permissions['can_update'],
        show_delete_buttons=permissions['can_delete'],
        show_upload_csv=permissions['can_upload_csv'],
        current_page=page,
        total_pages=total_pages,
        request=request,
        now=datetime.now(local_tz),
        limit=limit
    )

@blocklist_bp.route("/search", methods=["GET"])
@require_combined_authenticated('admin', 'editor', 'viewer')
def search_ip():
    """
    Search Blocklist entries by partial IP address or exact match.
    
    Returns JSON with matching entries limited to 20 results.
    Query parameter: ?ip=192.168 returns all entries that match that string.
    
    Args:
        ip (str): Query parameter containing IP address to search for
        
    Returns:
        dict: JSON response with matching entries or error message
    """
    audit = get_audit_logger()
    query = request.args.get("ip", "").strip()
    if not query:
        if audit:
            audit.log_system_error(
                'blocklist_search_failed', 
                'Missing ip parameter',
                error_category='validation'
            )
        return jsonify({"error": "Missing 'ip' parameter"}), 400

    try:
        matches = Blocklist.query.filter(
            cast(Blocklist.ip_address, String).ilike(f"%{query}%")
        ).limit(20).all()

        results = [
            {
                "id": entry.id,
                "ip_address": entry.ip_address,
                "blocks_count": entry.blocks_count,
                "added_at": entry.added_at.strftime("%Y-%m-%d %H:%M:%S") if entry.added_at else None,
                "expires_at": entry.expires_at.strftime("%Y-%m-%d %H:%M:%S") if entry.expires_at else None,
                "duration_hours": entry.duration.total_seconds() / 3600 if entry.duration else None,
                "comment": entry.comment,
                "created_by": entry.created_by
            }
            for entry in matches
        ]

        # Audit successful search
        if audit:
            audit._log_enhanced_event(
                logging.INFO, 
                'BLOCKLIST_SEARCH',
                {'query': query, 'results_count': len(results)}
            )

        return jsonify(results)

    except Exception as e:
        if audit:
            audit.log_system_error(
                'blocklist_search_exception', 
                str(e), 
                {'query': query},
                error_category='database'
            )
        return jsonify({"error": f"Search failed: {str(e)}"}), 500

@blocklist_bp.route("/update", methods=["POST"])
@require_combined_authenticated('admin', 'editor')
@require_permission('can_update')
def update():
    """
    Update an existing blocklist entry with new IP address, comment, or expiration time.
    Supports three update methods: time (specific datetime), duration (extend by hours), or block_forever.
    Creates backup in BlockHistory before making changes.
    
    Returns:
        str: Redirect to blocklist page with success/error message
    """
    LOCAL_TZ = ZoneInfo("America/New_York")
    audit = get_audit_logger()

    def parse_local(datetime_str):
        """Parse datetime string and convert to local timezone."""
        return datetime.strptime(datetime_str, "%Y-%m-%dT%H:%M").replace(tzinfo=LOCAL_TZ)

    is_api = request.is_json or request.headers.get("Authorization", "").startswith("Bearer ")
    
    try:
        if is_api:
            data = request.get_json()
        else:
            data = request.form

        entry_id = data.get("entry_id")
        ip_entry = Blocklist.query.get(entry_id)

        if not ip_entry:
            msg = "IP not found"
            if audit:
                audit.log_system_error('blocklist_update_failed', msg, {'entry_id': entry_id}, 'validation')
            if is_api:
                return jsonify({"error": msg}), 404
            else:
                flash(msg, "danger"); return redirect("/blocklist")

        old_values = {
            'ip_address': ip_entry.ip_address,
            'comment': ip_entry.comment,
            'expires_at': ip_entry.expires_at.isoformat() if ip_entry.expires_at else None,
            'added_at': ip_entry.added_at.isoformat() if ip_entry.added_at else None,
            'blocks_count': ip_entry.blocks_count,
            'duration_hours': ip_entry.duration.total_seconds() / 3600 if ip_entry.duration else None
        }

        # Save history before update
        db.session.add(BlockHistory(
            ip_address=ip_entry.ip_address,
            created_by=ip_entry.created_by,
            comment=ip_entry.comment,
            added_at=ip_entry.added_at,
            unblocked_at=ip_entry.expires_at
        ))
        sync_block_history_sequence()

        ip_address = data.get("ip_address")
        comment = data.get("comment")
        update_method = data.get("update_method", "time")
        time_added_str = data.get("time_added")

        if not (ip_address and comment and time_added_str):
            msg = "Missing required fields"
            if audit:
                audit.log_system_error('blocklist_update_failed', msg, {'entry_id': entry_id}, 'validation')
            if is_api:
                return jsonify({"error": msg}), 400
            flash(msg, "danger"); return redirect("/blocklist")

        time_added = parse_local(time_added_str)
        ip_entry.ip_address = ip_address
        ip_entry.comment = comment
        ip_entry.added_at = time_added.replace(tzinfo=None)

        if update_method == "time":
            unblock_str = data.get("time_unblocked")
            if not unblock_str:
                msg = "Unblock time is required"
                if audit:
                    audit.log_system_error('blocklist_update_failed', msg, {'entry_id': entry_id}, 'validation')
                if is_api:
                    return jsonify({"error": msg}), 400
                else:
                    flash(msg, "danger"); return redirect("/blocklist")

            unblock_time = parse_local(unblock_str)
            if unblock_time <= datetime.now(LOCAL_TZ):
                msg = "Unblock time must be in the future"
                if audit:
                    audit.log_system_error('blocklist_update_failed', msg, {'entry_id': entry_id}, 'validation')
                if is_api:
                    return jsonify({"error": msg}), 400
                else:
                    flash(msg, "danger"); return redirect("/blocklist")

            duration = unblock_time - time_added
            if duration.total_seconds() < 3600:
                msg = "Duration must be at least 1 hour"
                if audit:
                    audit.log_system_error('blocklist_update_failed', msg, {'entry_id': entry_id}, 'validation')
                if is_api:
                    return jsonify({"error": msg}), 400
                else:
                    flash(msg, "danger"); return redirect("/blocklist")

            ip_entry.expires_at = unblock_time.replace(tzinfo=None)
            ip_entry.duration = duration

        elif update_method == "duration":
            extend_str = data.get("extend_duration")
            if not extend_str:
                if audit:
                    audit.log_system_error(
                        'blocklist_update_failed', 
                        'Extension duration required', 
                        {'entry_id': entry_id},
                        error_category='validation'
                    )
                flash("Duration extension required", "danger"); return redirect("/blocklist")
            try:
                extend_hours = int(extend_str)
                if extend_hours < 1:
                    raise ValueError()
            except:
                msg = "Invalid duration extension"
                if audit:
                    audit.log_system_error('blocklist_update_failed', msg, {'entry_id': entry_id}, 'validation')
                if is_api:
                    return jsonify({"error": msg}), 400
                else:
                    flash(msg, "danger"); return redirect("/blocklist")

            current_expires = ip_entry.expires_at or datetime.now(LOCAL_TZ)
            if current_expires.tzinfo is None:
                current_expires = current_expires.replace(tzinfo=LOCAL_TZ)
            new_expires = current_expires + timedelta(hours=extend_hours)

            ip_entry.expires_at = new_expires.replace(tzinfo=None)
            ip_entry.duration = new_expires - time_added

        elif update_method == "block_forever":
            duration = timedelta(days=90 * 365)
            ip_entry.expires_at = (time_added + duration).replace(tzinfo=None)
            ip_entry.duration = duration

        else:
            msg = "Invalid update method"
            if audit:
                audit.log_system_error('blocklist_update_failed', msg, {'entry_id': entry_id}, 'validation')
            if is_api:
                return jsonify({"error": msg}), 400
            else:
                flash(msg, "danger"); return redirect("/blocklist")

        ip_entry.blocks_count += 1
        # Attempt SDN blocking (failures are non-critical)
        try:
            sdn_block(ip_entry.ip_address, remark=ip_entry.comment)
        except Exception as sdn_error:
            print(f"SDN block failed (continuing anyway): {sdn_error}")
        db.session.commit()

        new_values = {
            'ip_address': ip_entry.ip_address,
            'comment': ip_entry.comment,
            'expires_at': ip_entry.expires_at.isoformat() if ip_entry.expires_at else None,
            'added_at': ip_entry.added_at.isoformat() if ip_entry.added_at else None,
            'blocks_count': ip_entry.blocks_count,
            'duration_hours': ip_entry.duration.total_seconds() / 3600 if ip_entry.duration else None
        }

        if audit:
            audit.log_blocklist_update(
                record_id=ip_entry.id,
                ip_address=ip_entry.ip_address,
                old_values=old_values,
                new_values=new_values,
                method_context=update_method
            )

        msg = "IP updated successfully"
        if is_api:
            return jsonify({"message": msg, "id": ip_entry.id, "ip": ip_entry.ip_address}), 200
        else:
            flash(msg, "success"); return redirect("/blocklist")

    except Exception as e:
        db.session.rollback()
        msg = f"Update failed: {str(e)}"
        if audit:
            audit.log_system_error('blocklist_update_exception', msg, {'entry_id': request.form.get("entry_id")}, 'database')
        if is_api:
            return jsonify({"error": msg}), 500
        else:
            flash(msg, "danger"); return redirect("/blocklist")

@blocklist_bp.route("/delete_bulk", methods=["POST"])
@require_combined_authenticated('admin', 'editor')
@require_permission('can_bulk_delete')
def bulk_delete():
    """
    Handles deletion of one or more Blocklist entries by ID.
    Expects JSON with array of IDs: { "ids": [<id1>, <id2>, ...] }
    Works with both API (token) and web UI (form submission).
    
    Returns:
        str: Redirect to blocklist page with success/error message
    """
    audit = get_audit_logger()
    is_api = request.is_json or request.headers.get("Authorization", "").startswith("Bearer ")

    try:
        data = request.get_json() if is_api else request.form
        ids = data.get("ids")

        if not ids or not isinstance(ids, list):
            msg = "Invalid or missing 'ids' array"
            if audit:
                audit.log_system_error(
                    'blocklist_bulk_delete_failed', 
                    msg, 
                    {'received_data': data},
                    error_category='validation'
                )
            if is_api:
                return jsonify({"error": msg}), 400
            flash(msg, "danger")
            return redirect("/blocklist")

        ip_addresses = []
        deleted_count = 0

        for entry_id in ids:
            ip_entry = Blocklist.query.get(entry_id)
            if ip_entry:
                ip_addresses.append(ip_entry.ip_address)
                try:
                    network = ipaddress.ip_network(ip_entry.ip_address, strict=False)
                except:
                    pass
                db.session.delete(ip_entry)
                # Attempt SDN unblocking (failures are non-critical)
                try:
                    sdn_unblock(ip_entry.ip_address, remark=ip_entry.comment)
                except Exception as sdn_error:
                    print(f"SDN unblock failed (continuing anyway): {sdn_error}")
                deleted_count += 1

        db.session.commit()

        if audit:
            audit.log_blocklist_delete(count=deleted_count, ip_addresses=ip_addresses)

        msg = f"Deleted {deleted_count} entr{'y' if deleted_count == 1 else 'ies'}."

        if is_api:
            return jsonify({"message": msg}), 200
        else:
            flash(msg, "success")
            return redirect("/blocklist")

    except Exception as e:
        db.session.rollback()
        msg = f"Bulk deletion failed: {str(e)}"
        if audit:
            audit.log_system_error(
                'blocklist_bulk_delete_exception', 
                msg, 
                {'ids': data.get("ids") if 'data' in locals() else 'unknown'},
                error_category='database'
            )
        if is_api:
            return jsonify({"error": msg}), 500
        else:
            flash(msg, "danger")
            return redirect("/blocklist")

@blocklist_bp.route("/upload_csv", methods=["POST"])
@role_required('admin', 'editor')
@require_permission('can_upload_csv') 
def upload_blocklist_csv():
    """
    Upload and process a CSV file to batch add or update blocklist entries.
    Expected CSV columns: ip_address, comment, duration (in hours).
    Validates IP addresses, checks for safelist conflicts, and processes each row.
    Updates existing entries or creates new ones.
    
    Returns:
        str: Redirect to blocklist page with success/error message
    """
    audit = get_audit_logger()
    start_time = time.time()
    
    if "file" not in request.files:
        if audit:
            audit.log_system_error(
                'blocklist_csv_upload_failed', 
                'No file uploaded',
                error_category='validation'
            )
        flash("No file uploaded", "danger"); return redirect("/blocklist")

    file = request.files["file"]
    if not file.filename.endswith(".csv"):
        if audit:
            audit.log_system_error(
                'blocklist_csv_upload_failed', 
                'Invalid file format', 
                {'filename': file.filename},
                error_category='validation'
            )
        flash("Invalid file format. Only .csv allowed.", "danger"); return redirect("/blocklist")

    try:
        stream = StringIO(file.stream.read().decode("utf-8"))
        csv_input = csv.DictReader(stream)
    except Exception as e:
        if audit:
            audit.log_system_error(
                'blocklist_csv_upload_failed', 
                f'CSV parse error: {str(e)}', 
                {'filename': file.filename},
                error_category='validation'
            )
        flash(f"CSV parse error: {str(e)}", "danger"); return redirect("/blocklist")

    added, updated = 0, 0
    errors = []
    user_id = session.get("user_id")
    local_tz = ZoneInfo("America/New_York")
    now = datetime.now(local_tz)

    for row_num, row in enumerate(csv_input, start=2):
        raw_ip = row.get("ip_address", "").strip()
        comment = row.get("comment", "").strip()
        duration_str = row.get("duration", "24").strip()

        try:
            ip_address = str(ipaddress.ip_network(raw_ip, strict=False))
        except ValueError:
            error_msg = f"Row {row_num}: Invalid IP/subnet '{raw_ip}'"
            errors.append(error_msg)
            if audit:
                audit.log_system_error(
                    'blocklist_csv_row_failed', 
                    error_msg, 
                    {'row': row_num, 'ip': raw_ip},
                    error_category='validation'
                )
            continue

        conflicts = detect_safelist_conflicts(ip_address)
        if conflicts:
            conflict_types = [c['type'] for c in conflicts]
            error_msg = f"Row {row_num}: IP conflicts with safelist ({'exact' if 'exact' in conflict_types else 'overlap'})"
            errors.append(error_msg)
            if audit:
                audit.log_system_error(
                    'blocklist_csv_row_failed', 
                    error_msg, 
                    {'row': row_num, 'ip': ip_address, 'conflict_types': conflict_types},
                    error_category='security'
                )
            continue

        try:
            hours = int(duration_str)
            if hours < 1:
                raise ValueError()
        except:
            error_msg = f"Row {row_num}: Invalid duration '{duration_str}'"
            errors.append(error_msg)
            if audit:
                audit.log_system_error(
                    'blocklist_csv_row_failed', 
                    error_msg, 
                    {'row': row_num, 'duration': duration_str},
                    error_category='validation'
                )
            continue

        duration = timedelta(hours=hours)
        expires_at = now + duration

        existing = Blocklist.query.filter_by(ip_address=ip_address).first()
        if existing:
            db.session.add(BlockHistory(
                ip_address=existing.ip_address,
                created_by=existing.created_by,
                comment=existing.comment,
                added_at=existing.added_at,
                unblocked_at=existing.expires_at
            ))
            sync_block_history_sequence()

            # Prefer later expiration date
            if existing.expires_at and existing.expires_at > expires_at:
                final_expires = existing.expires_at
                final_duration = existing.duration
            else:
                final_expires = expires_at
                final_duration = duration

            existing.expires_at = final_expires.replace(tzinfo=None)
            existing.duration = final_duration
            existing.added_at = now.replace(tzinfo=None)
            existing.comment = comment
            existing.blocks_count += 1
            # Attempt SDN blocking (failures are non-critical)
            try:
                sdn_block(existing.ip_address, remark=comment)
            except Exception as sdn_error:
                print(f"SDN block failed (continuing anyway): {sdn_error}")
            updated += 1
        else:
            db.session.add(Blocklist(
                ip_address=ip_address,
                added_at=now.replace(tzinfo=None),
                expires_at=expires_at.replace(tzinfo=None),
                duration=duration,
                comment=comment,
                created_by=user_id,
                blocks_count=1
            ))
            # Attempt SDN blocking (failures are non-critical)
            try:
                sdn_block(ip_address, remark=comment)
            except Exception as sdn_error:
                print(f"SDN block failed (continuing anyway): {sdn_error}")
            added += 1

    try:
        db.session.commit()
        
        # Calculate processing time and audit successful CSV upload
        processing_time = time.time() - start_time
        if audit:
            audit.log_blocklist_csv_upload(
                added_count=added,
                updated_count=updated,
                error_count=len(errors),
                filename=file.filename,
                processing_time=processing_time
            )
            
    except Exception as e:
        db.session.rollback()
        error_msg = f"Database error: {str(e)}"
        errors.append(error_msg)
        if audit:
            audit.log_system_error(
                'blocklist_csv_commit_failed', 
                error_msg, 
                {
                    'added_before_error': added,
                    'updated_before_error': updated,
                    'filename': file.filename
                },
                error_category='database'
            )

    summary = f"{added} added, {updated} updated"
    if errors:
        summary += f" with {len(errors)} error(s): {' | '.join(errors)}"

    return redirect("/blocklist/?message=" + quote_plus(summary))