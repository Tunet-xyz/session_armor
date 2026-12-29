"""Settings for the example. Development values only: see the notes at each one."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# A real project reads its keys from a secret store. These fallbacks exist so
# the example runs with no set-up, and are public: never deploy with them.
SECRET_KEY = os.environ.get("NOTES_SECRET_KEY") or "example-only-django-secret-key-0123456789abcdef"
SESSION_ARMOR_STATE_KEY = (
    os.environ.get("NOTES_SESSION_ARMOR_STATE_KEY") or "example-only-state-key-0123456789abcdef"
)

DEBUG = True
ALLOWED_HOSTS = ["localhost", "127.0.0.1", "testserver"]

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    # Registers SessionArmor's system checks: python manage.py check --deploy
    "session_armor.adapters.django",
    "notes",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    # After sessions and authentication, or it protects nothing.
    "session_armor.adapters.django.SessionSecurityMiddleware",
    "session_armor.adapters.django.AuditMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
            ]
        },
    }
]
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": BASE_DIR / "db.sqlite3"}}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
USE_TZ = True

LOGIN_URL = "/login/"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = "/login/"

# Server-side sessions: terminating one deletes it for every copy of the cookie.
# As Django's own engine, but the table has a hash in place of what the cookie
# holds: whoever reads the database cannot use anybody's session.
SESSION_ENGINE = "session_armor.adapters.django.backends.db"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
# True in production. False here because runserver speaks plain HTTP.
SESSION_COOKIE_SECURE = False

SESSION_ARMOR_IDLE_TIMEOUT = 1_800  # 30 minutes without a request
SESSION_ARMOR_ABSOLUTE_TIMEOUT = 28_800  # 8 hours from sign-in
# Only a sign-in binds a session (notes/apps.py connects the receiver).
SESSION_ARMOR_REQUIRE_ESTABLISH = True

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"console": {"class": "logging.StreamHandler"}},
    "loggers": {
        # Session terminations and request outcomes from SessionArmor.
        "security.audit": {"handlers": ["console"], "level": "INFO"},
        # One line per authorization decision from AccessGate.
        "access_gate.audit": {"handlers": ["console"], "level": "INFO"},
    },
}
