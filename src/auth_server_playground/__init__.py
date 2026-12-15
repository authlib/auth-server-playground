import importlib.metadata
import logging
import os

from flask import Flask
from flask import Response
from flask import redirect
from flask import render_template
from flask import request
from flask import url_for
from werkzeug.middleware.proxy_fix import ProxyFix

from . import admin
from . import api
from . import endpoints
from . import interaction
from .csrf import setup_csrf
from .highlighting import highlight
from .highlighting import stylesheet
from .i18n import preferred_language
from .i18n import setup_i18n
from .metadata import current_metadata
from .metadata import discovery_urls
from .models import db
from .models import setup_sqlite
from .outbound import allowed_hosts
from .outbound import is_web_url
from .sentry import setup_sentry
from .store import current_document
from .store import init_database


def env_flag(name):
    """Read a boolean from the environment. Unset means false."""
    value = os.environ.get(name, "").strip().lower()
    if value in ("", "0", "false"):
        return False

    if value in ("1", "true"):
        return True

    raise ValueError(f"{name} must be true or false, got {value!r}")


def is_proxy_fix_enabled():
    """Read from the environment whether the application runs behind a proxy."""
    return env_flag("PROXY_FIX")


def create_app(config=None):
    """Create the Flask application, configured from the environment."""
    setup_sentry()
    app = Flask(__name__)
    # Serve the metadata in the order of RFC 8414 examples: issuer and endpoints first.
    app.json.sort_keys = False

    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
        "DATABASE_URL", "sqlite:///db.sqlite"
    )
    # The values of a failed query can be secrets. They stay out of the error
    # message, so out of the logs and of the Sentry reports.
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"hide_parameters": True}
    # Browsers do not send the session cookie with cross-site POST requests,
    # such as a forged consent form.
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    if config:
        app.config.update(config)

    # Neither Flask nor granian gives this logger a level. It would inherit
    # WARNING from the root logger, and hide the back-channel logout results.
    # The logger is created here, so that Flask sets DEBUG when app.debug is on.
    if app.logger.level == logging.NOTSET:
        app.logger.setLevel(logging.INFO)

    if is_proxy_fix_enabled():
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_prefix=1)

    # A wrong entry stops the server now, not at the first fetch.
    allowed_hosts()

    db.init_app(app)
    setup_sqlite(app)
    stored_key = init_database(app, os.environ.get("INITIAL_SNAPSHOT"))
    # Without SECRET_KEY, all the workers share the key stored in the database.
    app.config["SECRET_KEY"] = (
        app.config.get("SECRET_KEY") or os.environ.get("SECRET_KEY") or stored_key
    )

    setup_app(app)
    return app


def setup_app(app):
    setup_i18n(app)
    setup_csrf(app)

    version = {
        "app_version": importlib.metadata.version("auth-server-playground"),
        "repository_url": "https://github.com/authlib/auth-server-playground",
    }

    @app.context_processor
    def version_context():
        return version

    app.add_template_filter(highlight)
    app.add_template_test(is_web_url, "web_url")

    @app.route("/highlight.css")
    def highlight_css():
        """Serve the colors of the highlighted code."""
        response = Response(stylesheet(), mimetype="text/css")
        response.add_etag()
        return response.make_conditional(request)

    app.register_blueprint(endpoints.bp)
    app.register_blueprint(admin.bp)
    app.register_blueprint(api.bp)

    @app.route("/")
    def root():
        """Show the public home page: the issuer and the discovery URLs."""
        document = current_document()
        metadata_url, discovery_url = discovery_urls(document)
        return render_template(
            "home.html",
            metadata=current_metadata(document),
            metadata_url=metadata_url,
            discovery_url=discovery_url,
        )

    @app.route("/admin/")
    def admin_root():
        """Send the browser to the admin home page, in its language."""
        return redirect(url_for("admin.index", lang_code=preferred_language()))

    app.register_blueprint(interaction.bp)
