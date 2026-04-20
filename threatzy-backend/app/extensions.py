"""
Flask extensions initialization.
Centralized so all modules can import from here without circular imports.
"""
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
