# Modernizing Black Hole Routing

Flask-based web application for network security management with black hole routing capabilities.

## Quick Start

```bash
# Clone and setup
git clone <repository-url>
cd modernizing-black-hole
python3 start.py

# Access application
open http://localhost:8080
```

## Manual Setup

```bash
# Create virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Setup database
cd backend
python3 init_db.py
python3 create_test_users.py

# Start SDN simulator (separate terminal)
cd backend
python3 fake_sdn.py

# Run application
python3 app.py
```

## Features

- User authentication with role-based access control
- IP address blocking and whitelisting
- Bulk operations and CSV import/export
- Real-time dashboard analytics
- API token management
- Software-defined networking integration
- Comprehensive audit logging

## Tech Stack

- Backend: Flask, SQLAlchemy, PostgreSQL
- Frontend: Jinja2 templates, HTML/CSS/JavaScript
- Authentication: JWT tokens, session management
- Database: PostgreSQL with Alembic migrations

## API Structure

- `/auth/*` - Authentication and session management
- `/blocklist/*` - IP blocking operations
- `/safelist/*` - IP whitelisting operations
- `/users/*` - User management
- `/tokens/*` - API token management
- `/dashboard/*` - Analytics and reporting
- `/sdn/*` - SDN system integration

## Documentation

- [Backend Documentation](backend/README.md)
- [Frontend Documentation](frontend/README.md)

## About

Developed for Duke University's Office of Information Technology (OIT) to modernize black hole routing for enhanced network security.