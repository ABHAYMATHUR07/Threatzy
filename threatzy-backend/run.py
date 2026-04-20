"""
Threatzy Backend — Entry Point.

Usage:
    python run.py

Uses Waitress (production WSGI server) with request logging.
"""
import logging
import os

from app import create_app

config_name = os.environ.get("FLASK_ENV", "development")
app = create_app(config_name)

if __name__ == "__main__":
    from waitress import serve
    from paste.translogger import TransLogger

    # Setup request logging so you can see every request the app receives
    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger("wsgi")
    logger.setLevel(logging.INFO)

    # TransLogger wraps the app and logs each request (method, path, status, time)
    logged_app = TransLogger(app, setup_console_handler=False, logger=logger)

    port = int(os.environ.get("PORT", 5000))
    print(f"Threatzy backend serving on http://0.0.0.0:{port} (Waitress, 4 threads)")
    serve(logged_app, host="0.0.0.0", port=port, threads=4)
