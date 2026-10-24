"""
EvidenceShield AI - Flask Extensions
"""
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from flask_login import LoginManager
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

db = SQLAlchemy()
csrf = CSRFProtect()
login_manager = LoginManager()
login_manager.login_view = "auth.portal"
login_manager.login_message = "Please log in to access this page."
login_manager.login_message_category = "warning"

# Rate limiter — keyed on the real remote IP.
# The default limits applied here are conservative; individual routes can
# override or exempt themselves with @limiter.limit() / @limiter.exempt().
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[],          # no blanket limit; applied per-route
    storage_uri="memory://",    # in-process storage; swap for Redis in production
)
