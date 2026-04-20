"""
Threatzy Backend — Flask Application Factory.

Creates and configures the Flask app, registers blueprints,
initializes extensions, and sets up the background ingestion scheduler.
"""
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask
from sqlalchemy.engine import make_url

from app.extensions import db
from config import config_by_name, Config

logger = logging.getLogger(__name__)


def create_app(config_name: str = "development") -> Flask:
    """
    Application factory pattern.

    Args:
        config_name: One of 'development', 'production'.

    Returns:
        Configured Flask application.
    """
    app = Flask(__name__)

    # ── Load config ───────────────────────────────────────
    app.config.from_object(config_by_name.get(config_name, Config))
    _normalize_sqlite_database_uri(app)

    # ── Ensure directories exist ──────────────────────────
    os.makedirs(app.config["DATA_DIR"], exist_ok=True)
    os.makedirs(app.config["KEYS_DIR"], exist_ok=True)
    os.makedirs(app.config.get("SIG_DIR", "data/signatures"), exist_ok=True)

    # ── Initialize extensions ─────────────────────────────
    db.init_app(app)

    # ── Initialize rate limiter ───────────────────────────
    try:
        from flask_limiter import Limiter
        from flask_limiter.util import get_remote_address

        limiter = Limiter(
            get_remote_address,
            app=app,
            default_limits=[app.config.get("RATELIMIT_DEFAULT", "60/minute")],
            storage_uri="memory://",
        )
        app.limiter = limiter
        logger.info("Flask-Limiter initialized (in-memory)")
    except ImportError:
        logger.warning("flask-limiter not installed — rate limiting disabled.")
        app.limiter = None

    # ── Create database tables ────────────────────────────
    with app.app_context():
        from app.models.ioc import IOC  # noqa: F401
        db.create_all()

    # ── Register blueprints ───────────────────────────────
    from app.api.routes import api_bp
    app.register_blueprint(api_bp)

    # ── Security headers (production hardening) ───────────
    @app.after_request
    def _add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    # ── Setup background scheduler (optional) ─────────────
    _setup_scheduler(app)

    # ── Logging ───────────────────────────────────────────
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    logger.info("Threatzy backend initialized (config=%s)", config_name)

    return app


def _normalize_sqlite_database_uri(app: Flask) -> None:
    """
    Normalize SQLite DB URIs for Windows and ensure parent directories exist.
    """
    uri = app.config.get("SQLALCHEMY_DATABASE_URI")
    if not uri:
        raise ValueError("SQLALCHEMY_DATABASE_URI must be configured.")

    url = make_url(uri)
    if not url.drivername.startswith("sqlite"):
        return

    database = url.database
    if not database or database == ":memory:":
        return

    # Handle forms like "/C:/path/to/db.sqlite" on Windows.
    if (
        database.startswith("/")
        and len(database) > 3
        and database[2] == ":"
        and database[3] in ("/", "\\")
    ):
        database = database[1:]

    db_path = Path(database)
    if not db_path.is_absolute():
        project_root = Path(app.root_path).parent
        db_path = project_root / db_path

    db_path.parent.mkdir(parents=True, exist_ok=True)
    normalized_url = url.set(database=db_path.as_posix())
    app.config["SQLALCHEMY_DATABASE_URI"] = normalized_url.render_as_string(
        hide_password=False
    )


def _setup_scheduler(app: Flask) -> None:
    """
    Configure APScheduler to run the feed aggregation pipeline
    at the configured interval.

    In production, this could be replaced with Celery or a cron job.
    """
    try:
        from apscheduler.schedulers.background import BackgroundScheduler

        interval_hours = app.config.get("INGESTION_INTERVAL_HOURS", 6)

        def _run_ingestion():
            """Execute the full ingestion + delta pipeline."""
            with app.app_context():
                try:
                    from app.ingestion.aggregator import run_aggregation
                    from app.delta.generator import (
                        generate_deltas,
                        generate_full_snapshot,
                        generate_time_bucketed_deltas,
                    )

                    print("\n" + "=" * 60)
                    print("  [START] THREATZY INGESTION PIPELINE STARTED")
                    print("  [TIME]  Time: " + datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))
                    print("=" * 60 + "\n")

                    # Step 1: Ingest from all OSINT feeds and score
                    print("  --- Step 1/4: Ingesting OSINT feeds ---")
                    agg_result = run_aggregation()
                    logger.info("Aggregation result: %s", agg_result)
                    print(f"  [OK] Aggregation complete: {agg_result}\n")

                    # Step 2: Generate full snapshot (for first-time clients)
                    print("  --- Step 2/4: Generating full snapshot ---")
                    full_result = generate_full_snapshot(
                        data_dir=app.config["DATA_DIR"],
                        keys_dir=app.config["KEYS_DIR"],
                        sig_dir=app.config["SIG_DIR"],
                    )
                    logger.info("Full snapshot result: %s", full_result)

                    # Step 3: Generate signed deltas (incremental pipeline)
                    print("  --- Step 3/4: Generating incremental deltas ---")
                    delta_result = generate_deltas(
                        data_dir=app.config["DATA_DIR"],
                        keys_dir=app.config["KEYS_DIR"],
                        sig_dir=app.config["SIG_DIR"],
                    )
                    logger.info("Delta result: %s", delta_result)

                    # Step 4: Generate time-bucketed deltas (6h/12h/24h/72h)
                    print("  --- Step 4/4: Generating time-bucketed deltas ---")
                    bucket_result = generate_time_bucketed_deltas(
                        data_dir=app.config["DATA_DIR"],
                        keys_dir=app.config["KEYS_DIR"],
                        sig_dir=app.config["SIG_DIR"],
                    )
                    logger.info("Time-bucketed deltas: %s", bucket_result)

                    print("\n" + "=" * 60)
                    print("  [OK]   THREATZY INGESTION PIPELINE COMPLETE")
                    print(f"  [NEXT] Next run in {interval_hours} hours")
                    print("=" * 60 + "\n")

                except Exception as exc:
                    logger.exception("Ingestion pipeline failed: %s", exc)

        # Prevent double execution when using Flask's stat reloader in debug mode.
        # Flask's reloader spawns a child process with WERKZEUG_RUN_MAIN="true".
        # We skip the scheduler ONLY in the parent reloader process (when
        # WERKZEUG_RUN_MAIN is not set AND we're using Flask's dev server in debug).
        # With Waitress or other WSGI servers, WERKZEUG_RUN_MAIN is never set and
        # there's no reloader, so we always start the scheduler.
        is_reloader_parent = (
            app.debug
            and os.environ.get("WERKZEUG_RUN_MAIN") is None
            and os.environ.get("SERVER_SOFTWARE", "").startswith("Werkzeug")
        )
        if not is_reloader_parent:
            scheduler = BackgroundScheduler(daemon=True)
            scheduler.add_job(
                _run_ingestion,
                "interval",
                hours=interval_hours,
                id="feed_ingestion",
                name="OSINT Feed Ingestion",
                replace_existing=True,
                next_run_time=datetime.now(timezone.utc),  # run immediately on startup
            )
            scheduler.start()
            logger.info(
                "Scheduler started: ingestion every %d hours", interval_hours,
            )

    except ImportError:
        logger.warning(
            "APScheduler not installed — background ingestion disabled. "
            "Use cron or manual triggers instead."
        )
