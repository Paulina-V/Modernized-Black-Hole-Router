# Frontend Directory

This directory contains the frontend templates and static assets for the Modernizing Black Hole Routing web application.

## Overview

The frontend is built using Flask templates with HTML, CSS, and JavaScript. It provides a web-based interface for managing network security operations, user authentication, and data visualization with a responsive, modern design.

## Directory Structure

```
frontend/
├── templates/              # HTML templates
│   ├── auth.html          # Login and authentication page
│   ├── dashboard.html     # Main dashboard with analytics
│   ├── blocklist.html     # Blocklist management interface
│   ├── safelist.html      # Safelist management interface
│   ├── users.html         # User management interface
│   ├── tokens.html        # API token management interface
│   └── components/        # Reusable UI components
│       ├── flash-messages.html  # Flash message component
│       ├── pagination.html      # Pagination component
│       └── sidebar.html         # Navigation sidebar
├── static/                 # Static assets
│   ├── css/               # Stylesheets
│   │   └── style.css      # Main application styles
│   └── images/            # Image assets
│       ├── dukeLogo.png   # Duke University logo
│       └── dukeOIT.png    # Duke OIT logo
└── README.md              # This file
```

## Template Files

### Core Pages

- **`auth.html`** - User authentication page with login form and password reset functionality
- **`dashboard.html`** - Main dashboard showing analytics, statistics, and system overview
- **`blocklist.html`** - Interface for managing blocked IP addresses with bulk operations
- **`safelist.html`** - Interface for managing whitelisted IP addresses with conflict detection
- **`users.html`** - User management interface for administrators
- **`tokens.html`** - API token generation and management interface

### Components

- **`components/flash-messages.html`** - Reusable flash message component for user feedback
- **`components/pagination.html`** - Pagination component for data tables
- **`components/sidebar.html`** - Navigation sidebar with role-based menu items

## Static Assets

### CSS Styles

- **`style.css`** - Main stylesheet containing:
  - Layout and grid systems
  - Component styling (buttons, forms, tables)
  - Responsive design for mobile, tablet, and desktop
  - Color schemes and typography
  - Interactive elements (modals, dropdowns, tooltips)
  - Accessibility features (focus states, screen reader support)

### Images

- **`dukeLogo.png`** - Duke University branding
- **`dukeOIT.png`** - Duke Office of Information Technology branding

## Features

### User Interface

- **Responsive Design** - Works seamlessly on desktop, tablet, and mobile devices
- **Modern UI** - Clean, professional interface with Duke branding
- **Interactive Elements** - Modals, dropdowns, and dynamic content updates
- **Data Tables** - Sortable and filterable data tables with pagination
- **Forms** - User-friendly forms with client-side validation
- **Real-time Updates** - Dynamic content updates without page refresh

### Functionality

- **Authentication** - Secure login/logout functionality with session management
- **Role-based Access** - Different interfaces and features based on user roles (ADMIN, EDITOR, VIEWER)
- **Real-time Updates** - Dynamic content updates using AJAX
- **Data Export** - CSV export functionality for reports and data
- **Bulk Operations** - Multi-select and bulk actions for efficiency
- **Search and Filter** - Advanced search and filtering capabilities
- **Conflict Detection** - Visual indicators for IP conflicts between blocklist and safelist

### Security Features

- **Session Management** - Secure session handling with proper cleanup
- **Permission Checks** - UI elements hidden based on user permissions
- **CSRF Protection** - Cross-site request forgery protection on all forms
- **Input Validation** - Client-side and server-side validation
- **XSS Prevention** - Output escaping and sanitization

## Template Engine

The frontend uses **Jinja2** template engine with the following features:

- **Template Inheritance** - Base templates and layout inheritance for consistency
- **Macros** - Reusable template components for common UI elements
- **Filters** - Data formatting and manipulation utilities
- **Context Variables** - Dynamic data injection from backend
- **Conditional Rendering** - Role-based content display

## Integration with Backend

The frontend integrates with the backend through:

- **Flask Routes** - Direct integration with Flask application routes
- **AJAX Requests** - Asynchronous data loading and updates for better UX
- **Form Submissions** - Traditional form-based data submission with validation
- **Session Management** - Shared session state between frontend and backend
- **API Endpoints** - RESTful API integration for programmatic access

## Component System

### Flash Messages

The flash message component provides consistent user feedback:

```html
{% include 'components/flash-messages.html' %}
```

### Pagination

The pagination component handles data table navigation:

```html
{% include 'components/pagination.html' %}
```

### Sidebar Navigation

The sidebar component provides role-based navigation:

```html
{% include 'components/sidebar.html' %}
```

## Development

### Adding New Pages

1. Create a new HTML template in `templates/`
2. Add corresponding route in backend `api/` modules
3. Update navigation in `components/sidebar.html` if needed
4. Add any required CSS styles to `style.css`
5. Include necessary components (flash messages, pagination, etc.)

### Styling Guidelines

- Use consistent color scheme and typography
- Follow responsive design principles (mobile-first)
- Maintain accessibility standards (WCAG 2.1 AA)
- Use semantic HTML elements
- Keep CSS organized and well-commented
- Use CSS Grid and Flexbox for layouts

### JavaScript Integration

- Minimal JavaScript for enhanced user experience
- AJAX for dynamic content loading and form submission
- Form validation and submission handling
- Interactive elements and user feedback
- Progressive enhancement approach

## Browser Support

The frontend is designed to work with:

- Chrome (latest 2 versions)
- Firefox (latest 2 versions)
- Safari (latest 2 versions)
- Edge (latest 2 versions)
- Mobile browsers (iOS Safari, Chrome Mobile)

## Performance Considerations

- Optimized images and assets
- Minimal external dependencies
- Efficient CSS and JavaScript
- Server-side rendering for better SEO
- Lazy loading for large datasets
- Caching strategies for static assets

## Accessibility

The frontend follows accessibility best practices:

- **Semantic HTML** - Proper use of HTML5 semantic elements
- **Keyboard Navigation** - Full keyboard accessibility
- **Screen Reader Support** - ARIA labels and descriptions
- **Color Contrast** - WCAG AA compliant color ratios
- **Focus Management** - Clear focus indicators
- **Alternative Text** - Descriptive alt text for images

## Responsive Design

The interface adapts to different screen sizes:

- **Mobile (< 768px)** - Single column layout, collapsible navigation
- **Tablet (768px - 1024px)** - Two column layout, optimized touch targets
- **Desktop (> 1024px)** - Multi-column layout, hover effects

## Error Handling

The frontend provides user-friendly error handling:

- **Form Validation** - Real-time validation with helpful error messages
- **Network Errors** - Graceful handling of API failures
- **Permission Errors** - Clear messaging for access denied
- **System Errors** - User-friendly error pages and messages

## Testing

### Manual Testing

- Cross-browser compatibility testing
- Responsive design testing on various devices
- Accessibility testing with screen readers
- User acceptance testing with different roles

### Automated Testing

- Unit tests for JavaScript functions
- Integration tests for form submissions
- Visual regression testing for UI changes
- Performance testing for page load times 