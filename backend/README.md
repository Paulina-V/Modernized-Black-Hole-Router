# Backend Directory

This directory contains the Flask-based backend application for the Modernizing Black Hole Routing system.

## Overview

The backend provides a RESTful API for managing network security operations, user authentication, and data management. It's built with Flask and uses PostgreSQL as the database backend with comprehensive logging and audit trails.

## Directory Structure

```
backend/
├── api/                    # API routes and endpoints
│   ├── auth/              # Authentication and authorization
│   ├── blocklist/         # Blocklist management
│   ├── dashboard/         # Analytics and reporting
│   ├── safelist/          # Safelist management
│   ├── tokens/            # API token management
│   ├── users/             # User management
│   └── sdn/               # Software-defined networking integration
├── db/                    # Database models and data management
│   └── data/              # Data generation and loading scripts
├── logging_config/        # Logging configuration
├── migrations/            # Database migration files
├── app.py                 # Main Flask application
├── models.py              # Database models and schemas
├── config.py              # Application configuration
├── init_db.py             # Database initialization
├── create_test_users.py   # Test user creation
├── cleanup.py             # Data cleanup utilities
├── fake_sdn.py            # Mock SDN integration
├── requirements.txt       # Python dependencies
├── Dockerfile             # Container configuration
├── start.sh               # Application startup script
└── README.md              # This file
```

## Key Components

### Core Application Files

- **`app.py`** - Main Flask application with route registration and configuration
- **`models.py`** - SQLAlchemy database models for all entities
- **`config.py`** - Application configuration and environment variables
- **`init_db.py`** - Database connection and initialization

### API Modules

Each module in the `api/` directory handles specific functionality:

- **`auth/`** - User authentication, login/logout, session management, JWT token validation
- **`blocklist/`** - IP blocking operations, bulk operations, CSV import/export, conflict detection
- **`safelist/`** - IP whitelisting with expiration dates, conflict detection with blocklist
- **`users/`** - User management, role assignment, password management
- **`tokens/`** - API token generation and management for programmatic access
- **`dashboard/`** - Analytics, reporting, data visualization
- **`sdn/`** - Integration with software-defined networking systems

### Database Management

- **`db/`** - Database-related scripts and data management
- **`migrations/`** - Alembic database migration files
- **`create_test_users.py`** - Creates initial test users and data

### Logging

- **`logging_config/`** - Comprehensive logging setup for web requests and audit trails

### DevOps

- **`Dockerfile`** - Container configuration for deployment
- **`start.sh`** - Application startup script

## Getting Started

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Set up environment:**
   ```bash
   # Create .env file with database credentials
   cp .env.example .env  # if available
   # Edit .env with your PostgreSQL connection details
   ```

3. **Initialize database:**
   ```bash
   python init_db.py
   python create_test_users.py
   ```

4. **Run the application:**
   ```bash
   python app.py
   # Or use the startup script
   ./start.sh
   ```

## API Documentation

The API provides RESTful endpoints for:

- **Authentication**: `/auth/*` - Login, logout, session management, JWT validation
- **Blocklist**: `/blocklist/*` - IP blocking operations with bulk support
- **Safelist**: `/safelist/*` - IP whitelisting operations with conflict detection
- **Users**: `/users/*` - User management and administration
- **Tokens**: `/tokens/*` - API token management for programmatic access
- **Dashboard**: `/dashboard/*` - Analytics and reporting
- **SDN**: `/sdn/*` - Software-defined networking integration

## Security Features

- **Dual Authentication** - Session-based for web interface, JWT for API access
- **Role-Based Access Control** - Granular permissions system (ADMIN, EDITOR, VIEWER)
- **Audit Logging** - Complete audit trail for all operations
- **Password Hashing** - Secure password storage with Werkzeug
- **Session Management** - Secure session configuration
- **Token Security** - Hashed token storage and validation

## Database Models

The application uses the following main models:

- **User** - User accounts with roles and permissions
- **Blocklist** - Blocked IP addresses with metadata and expiration
- **Safelist** - Whitelisted IP addresses with expiration dates
- **UserToken** - API tokens for programmatic access
- **Historical** - Audit trail for all operations
- **BlockHistory** - History of blocking operations

## Development

For development, the application supports:

- Hot reloading with Flask debug mode
- Comprehensive logging with audit trails
- Database migrations with Alembic
- Containerized deployment with Docker
- Modular API architecture with blueprints

## Testing

### API Testing

Use Thunder Client or similar tools to test API endpoints:

```bash
# Test authentication
POST /auth/login
Content-Type: application/x-www-form-urlencoded
net_id=admin&password=password

# Test blocklist operations
POST /blocklist/add
Content-Type: application/json
Authorization: Bearer <token>
{
  "ip_address": "192.168.1.100",
  "comment": "Test block",
  "add_method": "duration",
  "duration": 24
}
```

### Unit Testing

```bash
# Run tests (if test suite is implemented)
python -m pytest tests/
```

## Configuration

### Environment Variables

Key configuration options:

```env
# Database
DATABASE_URL=postgresql://user:pass@host:port/db

# Security
SECRET_KEY=your-secret-key
JWT_SECRET=your-jwt-secret
JWT_ALGORITHM=HS256

# Application
FLASK_ENV=development
DEBUG=True
```

### Logging Configuration

The application uses a comprehensive logging system:

- **Web Logging** - HTTP request/response logging
- **Audit Logging** - User action and system event logging
- **Error Logging** - Exception and error tracking
- **Performance Logging** - Response time and resource usage

## Performance Considerations

### Database Optimization

- **Connection Pooling** - Efficient database connection management
- **Query Optimization** - Indexed queries for better performance
- **Pagination** - Efficient handling of large datasets
- **Caching** - Redis caching for frequently accessed data

### API Performance

- **Response Caching** - Cache frequently requested data
- **Async Operations** - Background processing for heavy operations
- **Rate Limiting** - Protection against API abuse
- **Compression** - Gzip compression for responses

## Monitoring

### Health Checks

- **Database Connectivity** - Monitor database connection health
- **SDN Integration** - Monitor SDN system connectivity
- **API Endpoints** - Monitor endpoint availability and performance
- **System Resources** - Monitor CPU, memory, and disk usage

### Alerting

- **Error Rates** - Alert on high error rates
- **Response Times** - Alert on slow response times
- **Security Events** - Alert on suspicious activities
- **System Health** - Alert on system issues

## Troubleshooting

### Common Issues

1. **Database Connection Errors**
   - Check DATABASE_URL configuration
   - Verify PostgreSQL is running
   - Check network connectivity

2. **Authentication Issues**
   - Verify JWT_SECRET is set
   - Check token expiration
   - Validate user permissions

3. **SDN Integration Issues**
   - Check SDN system connectivity
   - Verify API credentials
   - Review error logs

### Log Analysis

```bash
# Check application logs
tail -f logs/app.log

# Check audit logs
tail -f logs/audit.log

# Check error logs
tail -f logs/error.log
``` 