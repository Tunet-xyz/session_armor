# Timeouts and activity

*New after 1.2*, except for the two timeouts themselves.

A session ends

- when nobody has used it for 30 minutes, the **idle timeout** (`idle_timeout`, in Django
  `SESSION_ARMOR_IDLE_TIMEOUT`), and
- 8 hours after the user signed in, however busy they are, the **absolute timeout**
  (`absolute_timeout`, `SESSION_ARMOR_ABSOLUTE_TIMEOUT`).

The idle timeout is for the user who walks away from the screen. It can only do that if it
tells a user from a page. A page that asks for news every minute goes on asking when nobody
is there, and if each of these requests counts, the session does not end before the evening.
This guide is about that, and about telling somebody who reads or types for a long time that
their session is about to end.

## What counts as activity

| What happens | Activity |
| --- | --- |
| A request | Yes, unless it is one of the following |
| A request to one of the [`passive_paths`](#requests-that-a-page-sends-by-itself) | No |
| A WebSocket is opened, stays open, or carries a message | No |
| An `EventSource` connects, with a [`recheck_interval`](connections.md) | No: a browser does that again by itself, whenever the connection was cut |
| A request that looks like it, and gets something other than an event stream | Yes |
| `GET` of the [`status_path`](#ask-how-long-it-lasts) | No |
| `POST` to the `status_path` | Yes, that is what it is for |
| A request to an exempt path | No: nobody looks at its session |

What is no activity is verified all the same, and refused like any other request when the
session has timed out, was ended, or is used by another client. It only leaves the time of the
last activity as it was: in the session, in its [record](sessions.md), where the user can see
when each of their sessions was used last, and in the evidence (`last_activity_at`).

## Requests that a page sends by itself

Name their paths. In FastAPI and Starlette:

```python
from session_armor.adapters.starlette import SessionArmorMiddleware

app.add_middleware(
    SessionArmorMiddleware,
    guard=guard,
    identity_resolver=identity,
    passive_paths=("/unread", "/presence"),
)
```

`FlaskSessionArmor` has the same option. In Django it is a setting:

```python
SESSION_ARMOR_PASSIVE_PATHS = ["/unread/", "/presence/"]
```

Each covers the path and what is below it, as `exempt_paths` do: `/unread` covers
`/unread/count` and not `/unread-mail`. Leave out what a user asks for as well.

The page has no say in it, and there is no header for it. Whoever has stolen a cookie could
send it too, and use the session until the idle timeout while the list of the user's sessions
shows it as not used. An `EventSource` differs from other requests by its `Accept` header, and
anybody can send that as well. So the answer decides: a request with that header is no activity
if it gets an event stream, a 204, a redirect or an error, and it is if it gets a page or data.

If the path does not tell, because all queries of a site go to the same one, override
`is_passive()` in Django:

```python
from session_armor.adapters.django import SessionSecurityMiddleware


class SiteSessionSecurity(SessionSecurityMiddleware):
    def is_passive(self, request) -> bool:
        return super().is_passive(request) or request.GET.get("query") == "unread-count"
```

Decide by what the request can do, as here by the name of a query that is stored on the
server, and not by what it says about itself.

With the engine in another framework it is `guard.evaluate(session, identity, client,
passive=True)`.

## Ask how long it lasts

Choose a path that your application does not use, and the middleware answers there:

```python
app.add_middleware(
    SessionArmorMiddleware,
    guard=guard,
    identity_resolver=identity,
    status_path="/session",
)
```

`FlaskSessionArmor` has the same option. In Django:

```python
SESSION_ARMOR_STATUS_PATH = "/session"
```

A page of a user who is signed in reads

```json
{"signed_in": true, "idle_timeout_in": 1650, "absolute_timeout_in": 27000}
```

in whole seconds, rounded down. [Impersonation](impersonation.md) counts too: when it ends
sooner, that is the second number. If nobody is signed in, or the session is over, the answer
is `{"signed_in": false}`. It says no more than that, and it is a 200 and no redirect, so that
a script can read it.

`GET` is no activity, so a page may ask as often as it likes. `POST` is: with it the page says
that its user is there, and the idle timeout begins again. It needs no CSRF token, because it
does nothing that the next click on a link does not do.

It is exactly this path, with or without a slash at the end, as you write it. It is answered
below an exempt path too, and before the gates of a Django site.

For a page or an answer of your own, `sessions.time_left(request)` in Django and
`guard.time_left(assurance)` elsewhere return the same two as `TimeLeft(idle=…, absolute=…)`,
or `None` when the request has no verified session.

## Warn before the session ends

Whoever reads slowly, or types a long text, would lose the session and the text without a
word. [WCAG 2.2](https://www.w3.org/WAI/WCAG22/Understanding/timing-adjustable.html)
therefore wants users to be warned, with at least 20 seconds to go on by "a simple action"
(success criterion 2.2.1, level A), and
[NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/session/) allows it for both
timeouts (section 5.2).

In every page, with the path from above:

```html
<dialog id="idle" aria-labelledby="idle-title">
  <h2 id="idle-title">Are you still there?</h2>
  <p>You will be signed out in less than two minutes.</p>
  <button type="button">Stay signed in</button>
</dialog>
<div role="status">
  <p id="ending" hidden>Your session ends in less than two minutes. Save your work.</p>
</div>
```

```js
const WARNING = 120; // seconds before the end; less than half of the idle timeout
const idle = document.querySelector("#idle");
const ending = document.querySelector("#ending");
let active = false;
let timer;

async function check(method = active ? "POST" : "GET") {
  active = false;
  let next = 10; // seconds until it asks again
  try {
    const answer = await fetch("/session", { method });
    const session = await answer.json();
    if (!session.signed_in) {
      location.assign("/login");
      return;
    }
    const unused = session.idle_timeout_in - WARNING;
    const whole = session.absolute_timeout_in - WARNING;
    ending.hidden = whole > 0;
    if (unused > 0) idle.close();
    else if (!idle.open) idle.showModal();
    if (unused > 0 && whole > 0) next = Math.min(unused, whole, 600);
  } catch {
    // The network is gone. It may be back the next time.
    active ||= method === "POST";
  }
  clearTimeout(timer);
  timer = setTimeout(check, next * 1000);
}

for (const kind of ["pointerdown", "keydown"]) {
  addEventListener(kind, () => { active = true; }, { passive: true });
}
idle.querySelector("button").addEventListener("click", () => check("POST"));
idle.addEventListener("cancel", () => check("POST")); // the Escape key
addEventListener("pageshow", () => check()); // also when the user goes back to it
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) check();
});
```

- **Somebody who works in the page stays signed in**, also if that takes no request: they
  type, or everything goes over a [WebSocket](connections.md). The page tells the server that
  they were there when it asks the next time.
- **Somebody who does nothing is asked**, two minutes before the end. The button, the Escape
  key or a click anywhere in the page is an answer. What they do in another tab counts too:
  the page asks the server every 10 seconds while the question is open, and closes it.
- **When the session is over**, the page goes to the login page, and with it what it showed.
  That is up to 10 seconds after a timeout, and up to 10 minutes after something else that
  ends a session, unless the page has a [connection](connections.md) that ends with it. Save
  drafts on the server as people type if losing them would hurt.
- **The absolute timeout** comes whatever the user does. The page says so two minutes before.
  Signing in again is the only way to go on, so for WCAG one of the exceptions has to hold:
  a limit of more than 20 hours is one.

## What it does not do

- The idle timeout does not stop whoever uses a stolen session: they are active. That is what
  the [binding](security-model.md) and the absolute timeout are for.
- If your users act over an `EventSource` alone, as in a chat that opens one for each
  question, those requests are not activity with a `recheck_interval`. Send the question with
  a `POST`, or let the page use the script above.
- **An answer that stores the session again** puts it back as its request found it. If that
  request took long, as with long polling, what others have stored meanwhile is lost, the
  time of the last activity included, and the user is signed out while they work. Django does
  that if `SESSION_SAVE_EVERY_REQUEST` is `True`. Leave it at `False`: SessionArmor stores the
  session at each request that is activity, and with that Django renews the cookie.
  `check --deploy` reports it (`session_armor.W030`). With sessions in a cookie, Starlette's
  `SessionMiddleware` does it before Starlette 1.0, and Flask does it if the session is
  permanent. Flask-Session does it for every session. For both of them,
  `SESSION_REFRESH_EACH_REQUEST = False` turns it off.
- Django's own `SESSION_COOKIE_AGE` runs from the last time the session was saved. If it is
  shorter than the idle timeout, the session ends before the page has warned. The default is
  two weeks.
