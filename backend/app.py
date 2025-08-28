import os
import sys
import argparse
from flask import Flask, redirect, url_for, request
from flask_cors import CORS
from pathlib import Path
from dotenv import load_dotenv
from datetime import datetime, timezone, timedelta
from apscheduler.schedulers.background import BackgroundScheduler
from init_db import db
import logging
from logging_config.audit_logging import setup_audit_logging

# === Step 1: Set up environment ===
# Configure base directory and add to Python path for absolute imports
BASE_DIR = Path(__file__).resolve().parent
sys.path.append(str(BASE_DIR))  # For absolute imports
load_dotenv(dotenv_path=BASE_DIR / '.env')

# Configure template and static directories for Flask
TEMPLATE_DIR = BASE_DIR.parent / 'frontend' / 'templates'
STATIC_DIR = BASE_DIR.parent / 'frontend' / 'static'

# === Step 2: Import config ===
from config import Config

# === Step 2.1: Setup optimized logging ===
# Create logs directory in project root if it doesn't exist
logs_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs")
os.makedirs(logs_dir, exist_ok=True)

# File handler: logs everything at INFO and above to sdn_perf.log
file_handler = logging.FileHandler(os.path.join(logs_dir, 'sdn_perf.log'))
file_handler.setLevel(logging.INFO)
file_handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))

# Stream handler: only show WARNING and above in terminal to reduce noise
stream_handler = logging.StreamHandler()
stream_handler.setLevel(logging.WARNING)
stream_handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))

# Root logger setup with both handlers
logging.getLogger().handlers = [file_handler, stream_handler]
logging.getLogger().setLevel(logging.INFO)

# Suppress noisy third-party loggers to reduce log clutter
logging.getLogger('apscheduler').setLevel(logging.WARNING)
logging.getLogger('werkzeug').setLevel(logging.WARNING)

def create_app():
    """
    Create and configure the Flask application.
    
    This function sets up the Flask app with all necessary configurations,
    database connections, scheduled jobs, and route registrations.
    
    Returns:
        Flask: Configured Flask application instance
    """
    # Initialize Flask app with custom template and static directories
    app = Flask(
        __name__,
        static_folder=str(STATIC_DIR),
        template_folder=str(TEMPLATE_DIR)
    )

    # Set up the audit logger for comprehensive operation tracking
    setup_audit_logging(app)

    # Enable CORS for cross-origin requests (useful for API access)
    CORS(app)
    
    # Load configuration from Config class
    app.config.from_object(Config)

    # === Step 3: Validate DB URL ===
    # Ensure we have a valid PostgreSQL database URL
    database_url = app.config.get("SQLALCHEMY_DATABASE_URI", "")
    if not database_url.startswith("postgresql://"):
        raise RuntimeError("Invalid or missing DATABASE_URL. Must be a PostgreSQL URI.")

    # === Step 4: Initialize DB ===
    # Initialize SQLAlchemy with the Flask app
    db.init_app(app)

    # === Step 5: Setup cleanup job ===
    # Import cleanup functions and scheduler components
    from cleanup import process_expired_ips, cleanup_expired_ips
    from apscheduler.triggers.interval import IntervalTrigger
    from apscheduler.triggers.cron import CronTrigger

    def start_scheduler(app):
        """
        Initialize and start the background scheduler for automated tasks.
        
        Sets up two main jobs:
        1. Unblock job: Runs every second to process expired IP addresses
        2. Cleanup job: Runs daily at 2 AM to archive old entries
        
        Args:
            app: Flask application instance for context
        """
        scheduler = BackgroundScheduler()

        def unblock_job():
            """
            Background job to process expired IP addresses.
            
            This job runs every second to check for and unblock IP addresses
            that have reached their expiration time. It processes entries in
            batches for efficiency.
            """
            with app.app_context():
                try:
                    app.logger.info(f"Starting unblock job at {datetime.now(timezone.utc)}")
                    process_expired_ips()
                except Exception as e:
                    app.logger.error(f"Exception in unblock job: {e}", exc_info=True)

        def cleanup_job():
            """
            Background job to clean up old entries.
            
            This job runs daily at 2 AM to move expired entries older than
            90 days to the historical table and remove them from active tables.
            """
            with app.app_context():
                try:
                    app.logger.info("Starting daily cleanup job")
                    cleanup_expired_ips(expiration_days=90)
                except Exception as e:
                    app.logger.error(f"Exception in cleanup job: {e}", exc_info=True)

        # Add scheduled jobs with appropriate triggers
        scheduler.add_job(unblock_job, trigger=IntervalTrigger(seconds=1), id='unblock_job', replace_existing=True, max_instances=1)
        scheduler.add_job(cleanup_job, trigger=CronTrigger(hour=2, minute=0), id='cleanup_job', replace_existing=True, max_instances=1)

        scheduler.start()
        app.logger.info("APScheduler started")

    # Start the background scheduler
    start_scheduler(app)

    # === Step 6: Register Blueprints ===
    # Import and register all API blueprints with their URL prefixes
    from models import User, Blocklist, UserRole
    from api.auth.routes import auth_bp, get_user_permissions
    from api.blocklist.routes import blocklist_bp
    from api.safelist.routes import safelist_bp
    from api.users.routes import users_bp
    from api.dashboard.routes import dashboard_bp
    from api.tokens.routes import tokens_bp

    # Register each blueprint with its URL prefix
    app.register_blueprint(auth_bp, url_prefix="/auth")
    app.register_blueprint(blocklist_bp, url_prefix="/blocklist")
    app.register_blueprint(safelist_bp, url_prefix="/safelist")
    app.register_blueprint(users_bp, url_prefix="/users")
    app.register_blueprint(dashboard_bp, url_prefix="/dashboard")
    app.register_blueprint(tokens_bp, url_prefix="/tokens")

    # === Step 7: Routes and template helpers ===
    @app.route("/")
    def root():
        """
        Root route that redirects to the login page.
        
        Returns:
            Response: Redirect to authentication login page
        """
        from flask import session
        return redirect(url_for('auth.login_page'))

    @app.context_processor
    def inject_user_permissions():
        """
        Context processor to inject user permissions into all templates.
        
        This function runs before every template render and makes user
        permissions and role information available to all templates.
        
        Returns:
            dict: Dictionary containing user permissions and role information
        """
        from flask import session
        
        # Default permissions for unauthenticated users
        user_role = None
        permissions = {
            'can_create': False,
            'can_update': False,
            'can_delete': False,
            'can_view': True,
            'can_access_users': False,
            'can_bulk_delete': False,
            'can_upload_csv': False
        }

        # Get user ID from session or request headers
        user_id = session.get('user_id') or request.headers.get('X-User-ID')
        if user_id:
            try:
                # Query user and get their permissions
                user = User.query.get(int(user_id))
                if user and user.active:
                    user_role = user.role
                    permissions = get_user_permissions(user_role)
            except Exception:
                # If there's any error, use default permissions
                pass

        # Return permissions and role information for templates
        return dict(user_role=user_role, permissions=permissions, UserRole=UserRole)

    return app

# === Entry point ===
if __name__ == "__main__":
    # Parse command line arguments for port configuration
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=None, help='Port to run the Flask app on')
    args = parser.parse_args()

    # Create the Flask application
    app = create_app()
    
    # Create database tables in application context
    with app.app_context():
        print("Creating all tables in PostgreSQL...")
        #db.drop_all()  # Uncomment to reset database
        db.create_all()

    # Determine port from arguments, environment, or default
    port = args.port or int(os.getenv('PORT', 8080))
    host = '0.0.0.0'
    
    # Get the actual network IP address
    import socket
    try:
        # Get the actual IP address (not localhost)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        actual_ip = s.getsockname()[0]
        s.close()
    except:
        actual_ip = "127.0.0.1"
    
    print(f"\n==================================================")
    print(f"🚀 Starting Flask app on http://{host}:{port}")
    print(f"🌐 Go to: http://localhost:{port}")
    print(f"🌐 Network IP: http://{actual_ip}:{port}")
    print(f"==================================================\n")
    
    # Start the Flask development server
    app.run(host=host, port=port, debug=False)