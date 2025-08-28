"""
Dashboard Routes

This module provides the main dashboard functionality including:
- Dashboard statistics and metrics
- Recent activity tracking
- Data filtering and export capabilities
- Peak activity analysis (hourly and daily patterns)

The dashboard provides a comprehensive overview of the system's
blocklist and safelist operations with real-time statistics.
"""

import pandas as pd
import numpy as np
from flask import Blueprint, render_template, jsonify, request, redirect, session, Response
from flask_cors import cross_origin
from models import Blocklist, Safelist, Historical, User
from datetime import datetime, timedelta
from sqlalchemy import and_, func, extract, case, cast, String
from api.auth.routes import require_authenticated
from urllib.parse import quote_plus
import csv
from io import StringIO
from init_db import db

# Create blueprint for dashboard routes with custom template and static folders
dashboard_bp = Blueprint(
    'dashboard',
    __name__,
    template_folder='../../frontend/templates',
    static_folder='../../frontend/static'
)

@dashboard_bp.route('/', methods=['GET', 'POST'])
@require_authenticated()
@cross_origin()
def home():
    """
    Main dashboard page that displays system statistics and recent activity.
    
    This route provides a comprehensive overview of the system including:
    - Total counts of blocked and safelisted IPs
    - Peak activity times and patterns
    - Recent activity feed
    - Filterable statistics by date range
    
    Query Parameters:
        type: Filter type (today, last7, last30, or custom date range)
        from: Start date for custom range (YYYY-MM-DD format)
        to: End date for custom range (YYYY-MM-DD format)
    
    Returns:
        Rendered dashboard template with statistics and user information
    """
    try:
        # Extract filter parameters from request
        stat_type = request.args.get("type", "")
        from_date = request.args.get("from", "")
        to_date = request.args.get("to", "")

        # Calculate comprehensive dashboard statistics
        dashboard_data = calculate_dashboard_stats(stat_type, from_date, to_date)

        # Format timestamps for display in recent activity section
        for entry in dashboard_data.get("recent_activity", []):
            try:
                dt = pd.to_datetime(entry["added_at"])
                entry["added_at"] = dt.strftime("%m/%d/%Y, %I:%M:%S %p")
            except Exception:
                entry["added_at"] = "Invalid Date"

        # Get current user information for personalized welcome message
        user_id = session.get('user_id')
        current_user = User.query.get(user_id) if user_id else None
        welcome_message = f"Welcome {current_user.net_id}!" if current_user else "Welcome!"

        # Render dashboard with all calculated data
        return render_template(
            'dashboard.html',
            dashboard_data=dashboard_data,
            welcome_message=welcome_message,
            request=request
        )

    except Exception as e:
        # Handle any errors gracefully and provide fallback data
        print(f"Error in dashboard home: {e}")
        return render_template(
            'dashboard.html',
            dashboard_data={},
            welcome_message="Welcome!",
            error_message="Error loading dashboard data",
            request=request
        )

def calculate_dashboard_stats(stat_type="", from_date="", to_date=""):
    """
    Calculate comprehensive dashboard statistics using optimized database queries.
    
    This function performs server-side calculations to provide real-time
    statistics about the system's blocklist and safelist operations. It uses
    database aggregation functions for optimal performance.
    
    Args:
        stat_type (str): Type of filter to apply (today, last7, last30, or custom)
        from_date (str): Start date for custom range (YYYY-MM-DD format)
        to_date (str): End date for custom range (YYYY-MM-DD format)
    
    Returns:
        dict: Dictionary containing all dashboard statistics and metrics
    """
    try:
        print("=== Starting Optimized Dashboard Data Retrieval ===")
        
        # Get base counts - these are fast single-table queries
        total_blocked = Blocklist.query.count()
        total_safelist = Safelist.query.count()
        historical_count = Historical.query.count()
        
        print(f"Database Counts:")
        print(f"- Blocklist: {total_blocked}")
        print(f"- Safelist: {total_safelist}")
        print(f"- Historical: {historical_count}")

        # Calculate peak activity hour for the last week using database aggregation
        now = datetime.utcnow()
        week_ago = now - timedelta(days=7)
        
        # Query hourly activity from historical table for the last week
        weekly_historical = db.session.query(
            extract('hour', Historical.added_at).label('hour'),
            func.count().label('count')
        ).filter(
            Historical.added_at >= week_ago
        ).group_by(
            extract('hour', Historical.added_at)
        ).all()
        
        # Query hourly activity from blocklist table for the last week
        weekly_blocklist = db.session.query(
            extract('hour', Blocklist.added_at).label('hour'),
            func.count().label('count')
        ).filter(
            Blocklist.added_at >= week_ago
        ).group_by(
            extract('hour', Blocklist.added_at)
        ).all()
        
        # Combine hourly data from both tables and find peak hour
        hourly_counts = {}
        for hour, count in weekly_historical:
            hourly_counts[hour] = hourly_counts.get(hour, 0) + count
        for hour, count in weekly_blocklist:
            hourly_counts[hour] = hourly_counts.get(hour, 0) + count
        
        # Format peak hour for display
        peak_hour_formatted = "N/A"
        if hourly_counts:
            peak_hour = max(hourly_counts.items(), key=lambda x: x[1])[0]
            try:
                peak_hour_int = int(peak_hour)
                peak_hour_formatted = f"{peak_hour_int:02d}:00"
            except Exception:
                peak_hour_formatted = str(peak_hour)
            print(f"Peak hour this week: {peak_hour_formatted} (from {sum(hourly_counts.values())} records)")
        else:
            print("No records in the last 7 days")

        # Calculate peak activity day for the last month using database aggregation
        month_ago = now - timedelta(days=30)
        
        # Query daily activity from historical table for the last month
        monthly_historical = db.session.query(
            extract('dow', Historical.added_at).label('day_of_week'),
            func.count().label('count')
        ).filter(
            Historical.added_at >= month_ago
        ).group_by(
            extract('dow', Historical.added_at)
        ).all()
        
        # Query daily activity from blocklist table for the last month
        monthly_blocklist = db.session.query(
            extract('dow', Blocklist.added_at).label('day_of_week'),
            func.count().label('count')
        ).filter(
            Blocklist.added_at >= month_ago
        ).group_by(
            extract('dow', Blocklist.added_at)
        ).all()
        
        # Combine daily data and find peak day
        daily_counts = {}
        day_names = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday']
        for day_num, count in monthly_historical:
            day_name = day_names[int(day_num)]
            daily_counts[day_name] = daily_counts.get(day_name, 0) + count
        for day_num, count in monthly_blocklist:
            day_name = day_names[int(day_num)]
            daily_counts[day_name] = daily_counts.get(day_name, 0) + count
        
        # Determine peak day
        peak_day = "N/A"
        if daily_counts:
            peak_day = max(daily_counts.items(), key=lambda x: x[1])[0]
            print(f"Peak day this month: {peak_day} (from {sum(daily_counts.values())} records)")
        else:
            print("No records in the last 30 days")

        # Apply custom date range filters if specified
        if stat_type and from_date and to_date:
            try:
                # Parse date strings and create datetime objects
                from_dt = datetime.strptime(from_date, "%Y-%m-%d")
                to_dt = datetime.strptime(to_date, "%Y-%m-%d")
                to_dt = to_dt.replace(hour=23, minute=59, second=59)
                
                # Map stat types to their corresponding models and date columns
                model_map = {
                    "blocklist": (Blocklist, "added_at"),
                    "safelist": (Safelist, "added_at")
                }
                
                # Apply date range filter to the specified model
                if stat_type in model_map:
                    model, date_column = model_map[stat_type]
                    filtered_count = model.query.filter(
                        and_(
                            getattr(model, date_column) >= from_dt,
                            getattr(model, date_column) <= to_dt
                        )
                    ).count()
                    
                    # Update the appropriate count based on stat type
                    if stat_type == "blocklist":
                        total_blocked = filtered_count
                    elif stat_type == "safelist":
                        total_safelist = filtered_count
                        
            except ValueError:
                print("Invalid date format in filter")
        elif stat_type:
            # Apply predefined time-based filters
            now = datetime.now()
            if stat_type == "today":
                # Filter for today's entries only
                today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
                today_end = now.replace(hour=23, minute=59, second=59, microsecond=999999)
                total_blocked = Blocklist.query.filter(
                    and_(Blocklist.added_at >= today_start, Blocklist.added_at <= today_end)
                ).count()
                total_safelist = Safelist.query.filter(
                    and_(Safelist.added_at >= today_start, Safelist.added_at <= today_end)
                ).count()
            elif stat_type == "last7":
                # Filter for the last 7 days
                week_ago = now - timedelta(days=7)
                total_blocked = Blocklist.query.filter(Blocklist.added_at >= week_ago).count()
                total_safelist = Safelist.query.filter(Safelist.added_at >= week_ago).count()
            elif stat_type == "last30":
                # Filter for the last 30 days
                month_ago = now - timedelta(days=30)
                total_blocked = Blocklist.query.filter(Blocklist.added_at >= month_ago).count()
                total_safelist = Safelist.query.filter(Safelist.added_at >= month_ago).count()
            elif stat_type == "month":
                # Filter for the current month
                month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
                total_blocked = Blocklist.query.filter(Blocklist.added_at >= month_start).count()
                total_safelist = Safelist.query.filter(Safelist.added_at >= month_start).count()

        stats = {
            'total_blocked': total_blocked,
            'total_safelist': total_safelist,
            'peak_hour': peak_hour_formatted,
            'peak_day': peak_day
        }
        
        print("Calculated stats:", stats)

        # Calculate blocks by creator using database aggregation
        creator_stats = db.session.query(
            Historical.created_by,
            func.count().label('count')
        ).group_by(
            Historical.created_by
        ).all()
        
        blocks_by_creator = {str(creator): count for creator, count in creator_stats}
        
        # Add blocklist creators
        blocklist_creator_stats = db.session.query(
            Blocklist.created_by,
            func.count().label('count')
        ).group_by(
            Blocklist.created_by
        ).all()
        
        for creator, count in blocklist_creator_stats:
            creator_str = str(creator) if creator else "None"
            blocks_by_creator[creator_str] = blocks_by_creator.get(creator_str, 0) + count

        # Calculate timeline data using database aggregation (last 90 days only)
        ninety_days_ago = now - timedelta(days=90)
        
        timeline_historical = db.session.query(
            func.date(Historical.added_at).label('date'),
            func.count().label('count')
        ).filter(
            Historical.added_at >= ninety_days_ago
        ).group_by(
            func.date(Historical.added_at)
        ).all()
        
        timeline_blocklist = db.session.query(
            func.date(Blocklist.added_at).label('date'),
            func.count().label('count')
        ).filter(
            Blocklist.added_at >= ninety_days_ago
        ).group_by(
            func.date(Blocklist.added_at)
        ).all()
        
        timeline_data = {}
        for date, count in timeline_historical:
            date_str = date.strftime('%Y-%m-%d')
            timeline_data[date_str] = timeline_data.get(date_str, 0) + count
        for date, count in timeline_blocklist:
            date_str = date.strftime('%Y-%m-%d')
            timeline_data[date_str] = timeline_data.get(date_str, 0) + count

        # Calculate IP distribution in Python (not SQL)
        all_ips = [r.ip_address for r in db.session.query(Historical.ip_address).all()] + [r.ip_address for r in db.session.query(Blocklist.ip_address).all()]
        ipv4_count = sum(1 for ip in all_ips if isinstance(ip, str) and '.' in ip and ':' not in ip)
        ipv6_count = len(all_ips) - ipv4_count
        ip_distribution = {
            'ipv4': ipv4_count,
            'ipv6': ipv6_count
        }

        # Get recent activity (limit to last 5 entries from each table)
        recent_historical = Historical.query.order_by(
            Historical.added_at.desc()
        ).limit(5).all()
        
        recent_blocklist = Blocklist.query.order_by(
            Blocklist.added_at.desc()
        ).limit(5).all()
        
        # Combine and sort by date
        recent_activity = []
        for entry in recent_historical:
            recent_activity.append({
                'added_at': entry.added_at.isoformat(),
                'ip_address': entry.ip_address,
                'created_by': entry.created_by
            })
        for entry in recent_blocklist:
            recent_activity.append({
                'added_at': entry.added_at.isoformat(),
                'ip_address': entry.ip_address,
                'created_by': entry.created_by
            })
        
        # Sort by date and take top 5
        recent_activity.sort(key=lambda x: x['added_at'], reverse=True)
        recent_activity = recent_activity[:5]

        dashboard_data = {
            'stats': stats,
            'blocks_by_creator': blocks_by_creator,
            'timeline_data': timeline_data,
            'ip_distribution': ip_distribution,
            'recent_activity': recent_activity,
            'filter_applied': bool(stat_type and (from_date or stat_type in ["today", "last7", "last30", "month"]))
        }
        
        print("Final dashboard data calculated successfully")
        return dashboard_data

    except Exception as e:
        print(f"Error in calculate_dashboard_stats: {str(e)}")
        import traceback
        traceback.print_exc()
        return {
            'stats': {'total_blocked': 0, 'total_safelist': 0, 'peak_hour': 'N/A', 'peak_day': 'N/A'},
            'blocks_by_creator': {},
            'timeline_data': {},
            'ip_distribution': {'ipv4': 0, 'ipv6': 0},
            'recent_activity': [],
            'filter_applied': False
        }

# Keep API endpoints for backward compatibility
@dashboard_bp.route('/data')
@cross_origin()
def get_dashboard_data():
    dashboard_data = calculate_dashboard_stats()
    return jsonify(dashboard_data)

@dashboard_bp.route('/api/filter_stats')
@cross_origin()
def filter_stats():
    stat_type = request.args.get("type")  # blocklist or safelist
    from_date = request.args.get("from")
    to_date = request.args.get("to")

    if not (stat_type and from_date and to_date):
        return jsonify({"error": "Missing required parameters"}), 400

    try:
        from_dt = datetime.strptime(from_date, "%Y-%m-%d")
        to_dt = datetime.strptime(to_date, "%Y-%m-%d")
        # Add 23:59:59 to include the entire end date
        to_dt = to_dt.replace(hour=23, minute=59, second=59)
    except ValueError:
        return jsonify({"error": "Invalid date format (expected YYYY-MM-DD)"}), 400

    model_map = {
        "blocklist": (Blocklist, "added_at"),
        "safelist": (Safelist, "added_at")
    }

    if stat_type not in model_map:
        return jsonify({"error": "Invalid stat type"}), 400

    model, date_column = model_map[stat_type]
    
    try:
        count = model.query.filter(
            and_(
                getattr(model, date_column) >= from_dt,
                getattr(model, date_column) <= to_dt
            )
        ).count()
        
        return jsonify({
            "count": count,
            "stat_type": stat_type,
            "from_date": from_date,
            "to_date": to_date
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@dashboard_bp.route('/export_csv')
@require_authenticated()
def export_csv():
    """Export dashboard data as CSV using optimized database queries."""
    stat_type = request.args.get("type", "")
    from_date = request.args.get("from", "")
    to_date = request.args.get("to", "")

    # Build database queries with filters
    historical_query = Historical.query
    blocklist_query = Blocklist.query

    # Apply date filters
    if from_date:
        try:
            from_dt = datetime.strptime(from_date, "%Y-%m-%d")
            historical_query = historical_query.filter(Historical.added_at >= from_dt)
            blocklist_query = blocklist_query.filter(Blocklist.added_at >= from_dt)
        except ValueError:
            pass

    if to_date:
        try:
            to_dt = datetime.strptime(to_date, "%Y-%m-%d")
            to_dt = to_dt.replace(hour=23, minute=59, second=59)
            historical_query = historical_query.filter(Historical.added_at <= to_dt)
            blocklist_query = blocklist_query.filter(Blocklist.added_at <= to_dt)
        except ValueError:
            pass

    # Apply source filters
    if stat_type == "blocklist":
        historical_query = historical_query.filter(Historical.id == None)  # No historical records
    elif stat_type == "safelist":
        blocklist_query = blocklist_query.filter(Blocklist.id == None)  # No blocklist records

    # Stream the CSV response to avoid loading everything into memory
    def generate_csv():
        # Write header
        yield "added_at,unblocked_at,ip_address,created_by,source\n"
        
        # Stream historical records
        for record in historical_query.yield_per(1000):  # Process in chunks
            yield f'"{record.added_at.isoformat() if record.added_at else ""}","{record.unblocked_at.isoformat() if record.unblocked_at else ""}","{record.ip_address}","{record.created_by}","historical"\n'
        
        # Stream blocklist records
        for record in blocklist_query.yield_per(1000):  # Process in chunks
            yield f'"{record.added_at.isoformat() if record.added_at else ""}","{record.expires_at.isoformat() if record.expires_at else ""}","{record.ip_address}","{record.created_by}","blocklist"\n'

    return Response(
        generate_csv(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=dashboard_export.csv"}
    )