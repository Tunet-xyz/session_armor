"""
Minimal Django settings for running SessionArmor tests.
"""

import json
import os
from importlib.util import find_spec

SECRET_KEY = "test-secret-key-not-for-production"

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "django.contrib.sessions",
    "session_armor.adapters.django.registry",
]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": ":memory:",
    }
}
if os.environ.get("SESSION_ARMOR_TEST_DATABASE"):
    # A database server, as an entry of DATABASES in JSON: see CONTRIBUTING.md.
    DATABASES["default"] = json.loads(os.environ["SESSION_ARMOR_TEST_DATABASE"])

MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
]

try:
    import allauth  # noqa: F401
except ImportError:  # the allauth bridge's tests are skipped without it
    pass
else:
    INSTALLED_APPS += ["allauth", "allauth.account"]
    if find_spec("jwt") and find_spec("requests"):  # its "socialaccount" extra
        INSTALLED_APPS += [
            "allauth.socialaccount",
            "allauth.socialaccount.providers.openid_connect",
        ]
    # allauth refuses to start without its middleware.
    MIDDLEWARE += ["allauth.account.middleware.AccountMiddleware"]

SESSION_ENGINE = "django.contrib.sessions.backends.db"

# SessionArmor defaults
SESSION_ARMOR_ABSOLUTE_TIMEOUT = 28800
SESSION_ARMOR_IDLE_TIMEOUT = 1800
SESSION_ARMOR_BIND_IP = True
SESSION_ARMOR_BIND_USER_AGENT = True
SESSION_ARMOR_DETECT_CLAIM_DRIFT = True
SESSION_ARMOR_REQUIRE_BINDING = True
SESSION_ARMOR_TRUSTED_PROXY_DEPTH = 0
SESSION_ARMOR_TRUSTED_PROXY_CIDRS = ()
SESSION_ARMOR_AUDIT_PEPPER = "test-audit-pepper-long-enough"

LOGIN_URL = "/login/"

ROOT_URLCONF = "tests.urls"
