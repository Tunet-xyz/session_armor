import json
import logging
import os
import sys
from pathlib import Path

import pytest

# Ensure repo root is on sys.path so 'tests.settings' is importable
repo_root = str(Path(__file__).resolve().parent)
if repo_root not in sys.path:
    sys.path.insert(0, repo_root)

import django  # noqa: E402


def pytest_configure():
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tests.settings")
    django.setup()


class _Kept(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


@pytest.fixture(autouse=True)
def every_audit_line_is_translated():
    """Whatever any test makes the library write to its audit logger must also
    become a valid OCSF and a valid ECS event."""

    from session_armor.siem import ECSFormatter, OCSFFormatter
    from tests.siem_schemas import ecs_problems, ocsf_problems

    audit, kept = logging.getLogger("security.audit"), _Kept()
    audit.addHandler(kept)
    try:
        yield
    finally:
        audit.removeHandler(kept)
    for record in kept.records:
        event = json.loads(OCSFFormatter(service="tests").format(record))
        document = json.loads(ECSFormatter(service="tests").format(record))
        problems = [*ocsf_problems(event), *ecs_problems(document)]
        assert not problems, (record.getMessage(), problems)
        if record.getMessage().startswith("AUDIT"):
            assert event["activity_name"] != "Translation Error", record.getMessage()
