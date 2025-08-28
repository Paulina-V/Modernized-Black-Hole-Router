"""
Web Request Logging System

This module provides comprehensive web request logging for the Flask application.
It implements a custom logging formatter that creates detailed access logs in
combined log format with additional context information for monitoring and
debugging purposes.

The system logs all HTTP requests with status codes, response times, user agents,
and other relevant information for web traffic analysis.
"""

import logging
import time
from logging.handlers import RotatingFileHandler
from flask import request
import os

# Create logs directory in project root if it doesn't exist
logs_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "logs")
os.makedirs(logs_dir, exist_ok=True)

def setup_combined_logging(app):
    """
    Set up comprehensive web request logging for the Flask application.
    
    This function configures a custom logging formatter that handles both
    regular log messages and web request logs in combined log format.
    It also sets up request and teardown handlers to capture all HTTP activity.
    
    Args:
        app: Flask application instance to configure logging for
    """
    
    # Define a custom formatter that handles missing fields gracefully
    class WebRequestFormatter(logging.Formatter):
        """
        Custom log formatter for web requests and regular messages.
        
        This formatter handles both web request logs (in combined log format)
        and regular application logs with appropriate formatting for each type.
        """
        
        def format(self, record):
            """
            Format log records based on their type.
            
            For regular log messages, uses simple format.
            For web requests, uses combined log format with additional context.
            
            Args:
                record: LogRecord object to format
            
            Returns:
                str: Formatted log message
            """
            # For regular log messages (not web requests), use simple format
            if not hasattr(record, 'remote_addr'):
                return f"[{self.formatTime(record)}] {record.levelname}: {record.getMessage()}"
            
            # For web requests, use combined log format with additional context
            return (f"{record.remote_addr} - - [{self.formatTime(record, '%d/%b/%Y:%H:%M:%S %z')}] "
                   f'"{record.request_line}" {record.status_code} {record.response_length} '
                   f'"{record.referrer}" "{record.user_agent}"{record.extra_info}')
    
    # Create and configure the custom formatter
    formatter = WebRequestFormatter()

    # Set up rotating file handler (file only, no terminal output)
    # This prevents log files from growing too large and consuming disk space
    log_handler = RotatingFileHandler(
        os.path.join(logs_dir, "access.log"), 
        maxBytes=10_000_000,  # 10MB per file
        backupCount=5         # Keep 5 backup files
    )
    log_handler.setLevel(logging.INFO)
    log_handler.setFormatter(formatter)
    app.logger.addHandler(log_handler)
    app.logger.setLevel(logging.INFO)
    
    # Prevent Flask from adding its own handlers to avoid terminal spam
    app.logger.propagate = False

    # Log all requests with appropriate log levels based on status code
    @app.after_request
    def log_combined_format(response):
        """
        Log HTTP requests in combined log format with additional context.
        
        This function is called after each request is processed and logs
        detailed information about the request including status codes,
        response sizes, and additional context for monitoring.
        
        Args:
            response: Flask response object
        
        Returns:
            response: Unmodified response object
        """
        try:
            # Determine if this should be logged as an error/warning based on status code
            if response.status_code >= 500:
                log_level = logging.ERROR
                extra_info = " SERVER_ERROR"
            elif response.status_code >= 400:
                log_level = logging.WARNING
                if response.status_code == 401:
                    extra_info = " FAILED_LOGIN"
                elif response.status_code == 403:
                    extra_info = " ACCESS_DENIED"
                elif response.status_code == 404:
                    extra_info = " NOT_FOUND"
                else:
                    extra_info = f" CLIENT_ERROR_{response.status_code}"
            elif response.status_code >= 300:
                log_level = logging.INFO
                extra_info = " REDIRECT"
            else:
                log_level = logging.INFO
                extra_info = " SUCCESS"
            
            # Create log entry with all relevant request information
            remote_addr = request.remote_addr or '-'
            request_line = f"{request.method} {request.full_path.rstrip('?')} {request.environ.get('SERVER_PROTOCOL', 'HTTP/1.1')}"
            status_code = response.status_code
            response_length = response.calculate_content_length() or '-'
            referrer = request.referrer or '-'
            user_agent = request.user_agent.string or '-'
            
            # Log the request with all context information
            app.logger.log(log_level, '', extra={
                'remote_addr': remote_addr,
                'request_line': request_line,
                'status_code': status_code,
                'response_length': response_length,
                'referrer': referrer,
                'user_agent': user_agent,
                'extra_info': extra_info
            })
            
        except Exception as e:
            # Fallback logging if the custom format fails
            app.logger.error(f"Logging error: {e}")
        
        return response

    # Log failed requests or exceptions (for cases where exceptions occur before response)
    @app.teardown_request
    def log_exception_or_failure(exception):
        """
        Log exceptions that occur during request processing.
        
        This function is called when an exception occurs during request
        processing, providing a fallback logging mechanism for errors
        that happen before the response is created.
        
        Args:
            exception: Exception that occurred during request processing
        """
        if exception:
            try:
                # Extract request information for logging
                ip = request.headers.get('X-Forwarded-For', request.remote_addr or '-')
                method = request.method
                path = request.full_path.rstrip('?') or '/'
                protocol = request.environ.get('SERVER_PROTOCOL', 'HTTP/1.1')
                referrer = request.referrer or '-'
                user_agent = request.user_agent.string or '-'
                timestamp = time.strftime('%d/%b/%Y:%H:%M:%S +0000', time.gmtime())

                # Create log entry in combined format with exception details
                log = f'{ip} - - [{timestamp}] "{method} {path} {protocol}" 500 - "{referrer}" "{user_agent}" EXCEPTION: {str(exception)}'
                app.logger.error(log)
            except Exception as log_err:
                # If logging itself fails, use a simple error message
                app.logger.error(f"Teardown logging failed: {log_err}")