import os
from datetime import timedelta
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

class Config:
    """
    Application configuration class.
    
    This class contains all configuration settings for the Flask application,
    including database connections, session management, and security settings.
    All sensitive values are loaded from environment variables.
    """
    
    # Flask Secret Key - used for session encryption and CSRF protection
    # In production, this should be a strong, randomly generated key
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key-change-in-production")
    
    # Database Configuration
    # PostgreSQL connection string - must be provided via environment variable
    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL", "")
    # Disable SQLAlchemy modification tracking for better performance
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Session Management
    # How long user sessions remain valid (30 minutes)
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
    # Prevent JavaScript access to session cookies for security
    SESSION_COOKIE_HTTPONLY = True
    # CSRF protection level for session cookies
    SESSION_COOKIE_SAMESITE = 'Lax'

    # JWT Configuration
    # Secret key for JWT token signing and verification
    JWT_SECRET = os.getenv("JWT_SECRET")
    # Algorithm used for JWT token signing (HMAC with SHA-256)
    JWT_ALGORITHM = "HS256"