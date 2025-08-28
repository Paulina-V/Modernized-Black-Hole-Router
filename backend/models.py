from init_db import db 
from datetime import datetime
from enum import Enum
from sqlalchemy import Enum as SQLAlchemyEnum, Index, text
from sqlalchemy.dialects.postgresql import INET, INTERVAL
import hashlib
from markupsafe import escape
from sqlalchemy.orm import validates
import re
from zoneinfo import ZoneInfo

# Define Eastern timezone for consistent local time display
EASTERN = ZoneInfo("America/New_York")

class UserRole(Enum):
    """
    Enumeration of user roles in the system.
    
    Defines the three main user roles with their corresponding permissions:
    - ADMIN: Full system access including user management
    - EDITOR: Can create, update, and delete blocklist/safelist entries
    - VIEWER: Read-only access to view entries
    """
    ADMIN = "admin"
    EDITOR = "editor"
    VIEWER = "viewer"
    
class Blocklist(db.Model):
    """
    Database model for blocked IP addresses.
    
    This model stores information about IP addresses that have been blocked
    from accessing the network. Each entry includes details about who blocked
    it, when, why, and for how long.
    
    Attributes:
        id: Primary key identifier
        ip_address: The blocked IP address (PostgreSQL INET type)
        created_by: Foreign key to the user who created this block
        comment: Reason or description for the block
        added_at: Timestamp when the block was created
        duration: How long the block should last (PostgreSQL INTERVAL type)
        blocks_count: Number of times this IP has been blocked
        expires_at: When the block expires (calculated from added_at + duration)
        sdn_sent: Whether the block has been sent to the SDN controller
    """
    __tablename__ = 'blocklist'

    id = db.Column(db.Integer, primary_key=True, nullable=False)
    ip_address = db.Column(INET, nullable=False)
    created_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    comment = db.Column(db.Text, nullable=False)
    added_at = db.Column(db.DateTime(timezone=True), default=datetime.utcnow, nullable=False)
    duration = db.Column(INTERVAL, nullable=False)
    blocks_count = db.Column(db.Integer, nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=True)
    sdn_sent = db.Column(db.Boolean, default = False, nullable = False)

    # Database indexes for performance optimization
    __table_args__ = (
        # B-tree index on IP address for fast lookups
        Index('blocklist_ip_address_btree_idx', 'ip_address', postgresql_using='btree'),
        # Partial index for expired entries that haven't been sent to SDN
        Index('blocklist_unblock_idx', 'expires_at', postgresql_where=text('sdn_sent=false')),
    )

    @property
    def added_at_local(self):
        """
        Get the added_at timestamp converted to Eastern timezone.
        
        Returns:
            datetime: Localized timestamp or None if added_at is None
        """
        return self.added_at.astimezone(EASTERN) if self.added_at else None

    @property
    def expires_at_local(self):
        """
        Get the expires_at timestamp converted to Eastern timezone.
        
        Returns:
            datetime: Localized timestamp or None if expires_at is None
        """
        return self.expires_at.astimezone(EASTERN) if self.expires_at else None

class Safelist(db.Model):
    """
    Database model for whitelisted IP addresses.
    
    This model stores information about IP addresses that are explicitly
    allowed to access the network, even if they might otherwise be blocked.
    
    Attributes:
        id: Primary key identifier
        ip_address: The whitelisted IP address (PostgreSQL INET type, unique)
        created_by: Foreign key to the user who created this safelist entry
        added_at: Timestamp when the entry was created
        comment: Optional reason or description for the safelist entry
        duration: How long the safelist entry should last (PostgreSQL INTERVAL type)
        expires_at: When the safelist entry expires (calculated from added_at + duration)
    """
    __tablename__ = 'safelist'

    id = db.Column(db.Integer, primary_key=True, nullable=False)
    ip_address = db.Column(INET, nullable=False, unique=True)
    created_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    added_at = db.Column(db.DateTime(timezone=True), default=datetime.utcnow)
    comment = db.Column(db.Text, nullable=True)
    duration = db.Column(INTERVAL, nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=True)

    # Database index for performance optimization
    __table_args__ = (
        # B-tree index on IP address for fast lookups
        Index('safelist_ip_address_btree_idx', 'ip_address', postgresql_using='btree'),
    )

    @property
    def added_at_local(self):
        """
        Get the added_at timestamp converted to Eastern timezone.
        
        Returns:
            datetime: Localized timestamp or None if added_at is None
        """
        return self.added_at.astimezone(EASTERN) if self.added_at else None

    @property
    def expires_at_local(self):
        """
        Get the expires_at timestamp converted to Eastern timezone.
        
        Returns:
            datetime: Localized timestamp or None if expires_at is None
        """
        return self.expires_at.astimezone(EASTERN) if self.expires_at else None

class Historical(db.Model):
    """
    Database model for archived blocklist and safelist entries.
    
    This model stores historical records of previously active blocklist and
    safelist entries that have been cleaned up. Used for audit trails and
    historical analysis.
    
    Attributes:
        id: Primary key identifier
        ip_address: The IP address that was previously blocked/whitelisted
        created_by: Foreign key to the user who originally created the entry
        comment: Original reason or description for the entry
        added_at: When the original entry was created
        unblocked_at: When the entry was moved to historical (cleanup timestamp)
        duration: Original duration of the entry
        blocks_count: Number of times the IP was blocked (for blocklist entries)
    """
    __tablename__ = 'historical'

    id = db.Column(db.Integer, primary_key=True, nullable=False)
    ip_address = db.Column(INET, nullable=False)
    created_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    comment = db.Column(db.Text, nullable=False)
    added_at = db.Column(db.DateTime(timezone=True), default=datetime.utcnow, nullable=False)
    unblocked_at = db.Column(db.DateTime(timezone=True), nullable=True)
    duration = db.Column(INTERVAL, nullable=True)
    blocks_count = db.Column(db.Integer, nullable=True)

    @property
    def added_at_local(self):
        """
        Get the added_at timestamp converted to Eastern timezone.
        
        Returns:
            datetime: Localized timestamp or None if added_at is None
        """
        return self.added_at.astimezone(EASTERN) if self.added_at else None

    @property
    def unblocked_at_local(self):
        """
        Get the unblocked_at timestamp converted to Eastern timezone.
        
        Returns:
            datetime: Localized timestamp or None if unblocked_at is None
        """
        return self.unblocked_at.astimezone(EASTERN) if self.unblocked_at else None

class BlockHistory(db.Model):
    """
    Database model for tracking individual block events.
    
    This model provides a detailed audit trail of each time an IP address
    is blocked or unblocked, regardless of whether it's currently active.
    
    Attributes:
        id: Primary key identifier
        ip_address: The IP address that was blocked/unblocked
        created_by: Foreign key to the user who performed the action
        comment: Reason or description for the action
        added_at: When the block action occurred
        unblocked_at: When the unblock action occurred (if applicable)
    """
    __tablename__ = 'block_history'

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    ip_address = db.Column(INET, nullable=True)
    created_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    comment = db.Column(db.Text, nullable=True)
    added_at = db.Column(db.DateTime(timezone=True), default=datetime.utcnow, nullable=False)
    unblocked_at = db.Column(db.DateTime(timezone=True), nullable=True)

    @property
    def added_at_local(self):
        """
        Get the added_at timestamp converted to Eastern timezone.
        
        Returns:
            datetime: Localized timestamp or None if added_at is None
        """
        return self.added_at.astimezone(EASTERN) if self.added_at else None

    @property
    def unblocked_at_local(self):
        """
        Get the unblocked_at timestamp converted to Eastern timezone.
        
        Returns:
            datetime: Localized timestamp or None if unblocked_at is None
        """
        return self.unblocked_at.astimezone(EASTERN) if self.unblocked_at else None

class User(db.Model):
    """
    Database model for system users.
    
    This model stores information about users who can access the system,
    including their authentication credentials, roles, and permissions.
    
    Attributes:
        id: Primary key identifier
        net_id: Unique network ID (username) for the user
        role: User's role in the system (admin, editor, or viewer)
        added_at: When the user account was created
        active: Whether the user account is currently active
        needs_password_reset: Whether the user needs to reset their password
        password_hash: Hashed password for web interface authentication
    """
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True, nullable=False)
    net_id = db.Column(db.String(10), unique=True, nullable=False)
    role = db.Column(SQLAlchemyEnum(UserRole, name='user_role'), nullable=False)
    added_at = db.Column(db.DateTime(timezone=True), default=datetime.utcnow, nullable=False)
    active = db.Column(db.Boolean, default=True, nullable=False)
    needs_password_reset = db.Column(db.Boolean, default=True, nullable=False)
    password_hash = db.Column(db.Text, nullable=False, unique=False)

    # Relationship definitions for database queries
    blocklist_entries = db.relationship('Blocklist', backref='owner', lazy=True)
    safelist_entries = db.relationship('Safelist', backref='owner', lazy=True)
    historical_entries = db.relationship('Historical', backref='owner', lazy=True)
    block_history_entries = db.relationship('BlockHistory', backref='owner', lazy=True)
    user_tokens = db.relationship('UserToken', back_populates='user', lazy=True)

    @property
    def added_at_local(self):
        """
        Get the added_at timestamp converted to Eastern timezone.
        
        Returns:
            datetime: Localized timestamp or None if added_at is None
        """
        return self.added_at.astimezone(EASTERN) if self.added_at else None




class UserToken(db.Model):
    """
    Database model for user API tokens.
    
    This model stores additional API tokens that users can create for
    different purposes (e.g., different applications or services).
    
    Attributes:
        id: Primary key identifier
        token: The actual API token value
        token_name: Human-readable name for the token
        token_preview: First 16 characters of the token for display
        user_id: Foreign key to the user who owns this token
        created_at: When the token was created
        revoked: Whether the token has been revoked
    """
    __tablename__ = 'user_tokens'

    id = db.Column(db.Integer, primary_key=True)
    token = db.Column(db.Text, unique=True, index=True, nullable=False)
    token_name = db.Column(db.String(100), nullable=False, unique=False)
    token_preview = db.Column(db.String(16), nullable=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    created_at = db.Column(
    db.DateTime(timezone=True),
    default=lambda: datetime.now(ZoneInfo("UTC")),
    nullable=False
)
    revoked = db.Column(db.Boolean, default=False, nullable=False)

    # Relationship to the user who owns this token
    user = db.relationship('User', back_populates='user_tokens')

    @property
    def created_at_local(self):
        """
        Get the created_at timestamp converted to Eastern timezone.
        
        Handles both timezone-aware and naive datetime objects.
        
        Returns:
            datetime: Localized timestamp or None if created_at is None
        """
        if not self.created_at:
            return None
        # Convert naive UTC to aware datetime
        dt = self.created_at
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=ZoneInfo("UTC"))
        return dt.astimezone(EASTERN)

def __repr__(self):
    """
    String representation of the model instance.
    
    Returns:
        str: Human-readable representation of the model
    """
    return f"<IP: {self.ip}>"