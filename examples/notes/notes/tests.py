"""Tests for the example: the policies alone, then the views end to end.

Run them with ``python manage.py test``.
"""

from access_gate import Resource, Subject
from access_gate.testing import PolicyCase, assert_policy_cases
from django.contrib.auth.models import Group, User
from django.contrib.sessions.models import Session
from django.test import Client, TestCase

from session_armor import ASSURANCE_CONTEXT_KEY
from session_armor.adapters.django.testing import force_login
from session_armor.testing import trusted_assurance, unverified_assurance

from .models import Note
from .policies import build_engine


def evidence(assurance) -> dict[str, object]:
    """Session evidence as the views pass it to AccessGate."""

    return {ASSURANCE_CONTEXT_KEY: dict(assurance.to_authorization_context())}


ALICE = Subject("1", authenticated=True)
BOB = Subject("2", authenticated=True)
MODERATOR = Subject("3", authenticated=True, roles=frozenset({"moderator"}))
ALICES_NOTE = Resource("note", "1", attributes={"owner_id": "1"})


class PolicyTests(TestCase):
    """No HTTP and no database: the rules, as a table."""

    def test_the_rules(self) -> None:
        alice = evidence(trusted_assurance("1"))
        bob = evidence(trusted_assurance("2"))
        moderator = evidence(trusted_assurance("3", age=30))
        cases = [
            PolicyCase.allow(ALICE, "note.list", context=alice, name="anyone signed in lists"),
            PolicyCase.allow(ALICE, "note.create", context=alice, name="and creates"),
            PolicyCase.allow(ALICE, "note.read", ALICES_NOTE, context=alice, name="owner reads"),
            PolicyCase.deny(
                BOB,
                "note.read",
                ALICES_NOTE,
                context=bob,
                policy="owner",
                name="another user does not read",
            ),
            PolicyCase.deny(
                ALICE,
                "note.delete",
                ALICES_NOTE,
                context=alice,
                policy="role",
                name="an owner is not a moderator",
            ),
            PolicyCase.allow(
                MODERATOR,
                "note.delete",
                ALICES_NOTE,
                context=moderator,
                name="a moderator who just signed in deletes",
            ),
            PolicyCase.deny(
                MODERATOR,
                "note.delete",
                ALICES_NOTE,
                context=evidence(trusted_assurance("3", age=3_600)),
                policy="recent_login",
                name="a moderator who signed in an hour ago does not",
            ),
            PolicyCase.deny(
                ALICE,
                "note.list",
                context=evidence(unverified_assurance()),
                policy="session_assurance",
                name="no verified session, no access",
            ),
            PolicyCase.deny(
                ALICE,
                "note.list",
                context=bob,
                policy="session_assurance",
                name="evidence for another user is refused",
            ),
            PolicyCase.deny(
                MODERATOR,
                "note.publish",
                context=moderator,
                name="an action no policy names is denied by default",
            ),
        ]

        assert_policy_cases(build_engine(), cases, require_exercised=True)


class ViewTests(TestCase):
    """The whole stack: Django's test client, both middleware, the real policies."""

    @classmethod
    def setUpTestData(cls) -> None:
        cls.alice = User.objects.create_user("alice", password="correct horse battery")
        cls.bob = User.objects.create_user("bob", password="correct horse battery")
        cls.moderator = User.objects.create_user("mod", password="correct horse battery")
        cls.moderator.groups.add(Group.objects.create(name="moderator"))
        cls.note = Note.objects.create(owner=cls.alice, title="Alice's note")

    def signed_in(self, username: str, **headers: str) -> Client:
        client = Client(headers={"user-agent": "ExampleBrowser/1.0", **headers})
        response = client.post(
            "/login/", {"username": username, "password": "correct horse battery"}
        )
        self.assertEqual(response.status_code, 302)
        return client

    def test_an_anonymous_visitor_is_sent_to_sign_in(self) -> None:
        self.assertRedirects(Client().get("/"), "/login/?next=/")

    def test_the_owner_reads_and_another_user_does_not(self) -> None:
        url = f"/notes/{self.note.pk}/"

        self.assertEqual(self.signed_in("alice").get(url).json()["title"], "Alice's note")
        self.assertEqual(self.signed_in("bob").get(url).status_code, 403)

    def test_only_a_moderator_deletes(self) -> None:
        url = f"/notes/{self.note.pk}/delete/"

        self.assertEqual(self.signed_in("alice").post(url).status_code, 403)
        self.assertTrue(Note.objects.filter(pk=self.note.pk).exists())

        self.assertRedirects(self.signed_in("mod").post(url), "/")
        self.assertFalse(Note.objects.filter(pk=self.note.pk).exists())

    def test_a_session_cookie_presented_by_another_browser_is_terminated(self) -> None:
        alice = self.signed_in("alice")
        self.assertEqual(alice.get("/").status_code, 200)

        with self.assertLogs("security.audit", level="WARNING") as logs:
            stolen = alice.get("/", headers={"user-agent": "SomeoneElse/2.0"})

        self.assertRedirects(stolen, "/login/", fetch_redirect_response=False)
        self.assertIn("fingerprint_mismatch", logs.output[0])
        # The session is gone on the server: the real browser must sign in again.
        self.assertRedirects(alice.get("/"), "/login/?next=/")

    def test_what_the_database_has_of_a_session_opens_nothing(self) -> None:
        alice = self.signed_in("alice")
        stored = Session.objects.get()
        self.assertNotEqual(stored.session_key, alice.cookies["sessionid"].value)

        reader = Client(headers={"user-agent": "ExampleBrowser/1.0"})
        reader.cookies["sessionid"] = stored.session_key
        with self.assertLogs("security.audit", level="CRITICAL") as logs:
            self.assertRedirects(reader.get("/"), "/login/?next=/")

        self.assertIn("session.store_leaked", logs.output[0])
        self.assertEqual(alice.get("/").status_code, 200)

    def test_a_session_that_no_sign_in_bound_is_refused(self) -> None:
        client = Client(headers={"user-agent": "ExampleBrowser/1.0"})
        # Django's force_login() signs in with a request that has no client
        # address, so SessionArmor cannot bind the session to this browser.
        with self.assertLogs("session_armor.session", level="WARNING"):
            client.force_login(self.alice)

        with self.assertLogs("security.audit", level="WARNING") as logs:
            response = client.get("/")

        self.assertRedirects(response, "/login/", fetch_redirect_response=False)
        self.assertIn("session_not_established", logs.output[0])

    def test_the_session_armor_helper_signs_in_without_the_login_form(self) -> None:
        client = Client(headers={"user-agent": "ExampleBrowser/1.0"})

        force_login(client, self.alice, user_agent="ExampleBrowser/1.0")

        self.assertEqual(client.get("/").status_code, 200)
