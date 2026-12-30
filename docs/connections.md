# Connections that stay open

*New after 1.2.*

A WebSocket or an event stream is verified when it is opened, and can then stay
open for hours. The user signs out in another tab, a stolen session is ended, an
account is disabled: the connection goes on, and what the application sends over
it still goes to whoever opened it.

SessionArmor can look at the session again while the connection is open, and close
the connection when the session is over. That is off until you turn it on.
[Whose pages may open a WebSocket](#whose-pages-may-open-a-websocket) is checked without that.

## Turn it on

In FastAPI and Starlette it is an option of the middleware:

```python
from session_armor.adapters.starlette import SessionArmorMiddleware

app.add_middleware(
    SessionArmorMiddleware,
    guard=guard,
    identity_resolver=identity,
    recheck_interval=20,  # seconds
)
```

`FlaskSessionArmor` has the same option, for the event streams that your views return.
[A WebSocket in Flask](#flask) is a loop of your own, and needs a line there instead.

In Django it is a setting, for the event streams that your views return and for the
WebSockets behind [the middleware for them](#websockets-in-django):

```python
SESSION_ARMOR_RECHECK_INTERVAL = 20  # seconds
```

Your routes, views and consumers stay as they are. The connection is closed

- **at once**, when the session ends in the same process: the user signs out,
  `end_session()`, `end_all_sessions()` or `credential_changed()` is called, an
  identity provider sends a sign-out, the session limit ends the oldest session;
- **when the session times out**, at that moment;
- **within that many seconds** for everything else: the session was ended by another
  process, the time before which sessions are no longer valid was moved, the claims have
  changed, or the user is no longer signed in or somebody else.

This needs a [session registry](sessions.md). Without one nobody can tell that a session
which the browser holds was ended: only the timeouts, `sessions_valid_after`, the claims
and the identity end a connection. If sessions are on the server, a sign-out is noticed
without a registry too. So it is in Django, unless they are in `signed_cookies`, and in
Flask with an extension such as Flask-Session.

### FastAPI and Starlette

**SessionArmor lets visitors through**, and that includes their WebSockets and event streams.
Where only users belong, the route has to refuse everybody else. In FastAPI the dependency for
[sensitive routes](frameworks.md#fastapi-and-starlette) does it for a WebSocket as well, with
all that it can require. The handshake is answered with a 401, or a 403 if the session does not
meet a requirement:

```python
from fastapi import Depends, WebSocket

from session_armor.adapters.starlette import require_trusted_session


@app.websocket("/ws/chat/")
async def chat(websocket: WebSocket, _=Depends(require_trusted_session())):
    await websocket.accept()
    ...
```

Before 0.41, Starlette does not send that answer. The route does not run there either, and
the server answers with a 500 of its own.

A user whose session cannot be used, because it has timed out, was ended, or is used by
another client than the one it was bound to, gets a 403 before any route hears of it.

Your `identity_resolver` is called for each look, on the connection as it was when
it was opened. If it reads the user from the session, it finds the same user each
time. Have it ask the database when a disabled or deleted account must lose its
connections too; `evaluate_in_thread=True` covers the engine's own check and not the
resolver, so an `async` one is best for that.

### Flask

**An event stream** has a thread or a greenlet that waits for your generator, and nothing can
interrupt it. The stream ends when the generator next has something to send, which is not
sent. If it can be quiet for long, have it send a comment (`": \n\n"`) every few seconds.

**A WebSocket** is verified when it is opened, like any other request, if it comes to a route
of Flask's as with [Flask-Sock](https://flask-sock.readthedocs.io/). After that it is a loop
of your own, and `armor.recheck()` looks at the session again:

```python
@sock.route("/ws/chat")
def chat(ws):
    message = None
    while armor.recheck().ok:
        if message is not None:
            ws.send(answer(message))
        message = ws.receive(timeout=20)
    ws.close(3000, "Session ended.")
```

In this order each message is answered after a look, and none that came when the session was
over. `receive()` returns after 20 seconds without a message, so the WebSocket is closed by
then. A visitor's is closed at once: the first look is before the first message, and nobody is
signed in. `recheck_interval` is not needed for it.

**Flask-SocketIO** calls its handlers outside of Flask's requests. Nothing has verified the
session there, so a handler has to ask, in `connect` and for each event. A client that only
listens sends no events, so something has to look at it from time to time:

```python
connected = {}


@socketio.on("connect")
def connect():
    if not armor.recheck().ok:
        return False
    connected[request.sid] = request.environ


@socketio.on("disconnect")
def gone(*_reason):
    connected.pop(request.sid, None)


@socketio.on("say")
def say(message):
    if not armor.recheck().ok:
        disconnect()
        return
    ...


def watch():
    while True:
        socketio.sleep(20)
        for sid, environ in list(connected.items()):
            with app.request_context(environ):
                if not armor.recheck().ok:
                    disconnect(sid, "/")


socketio.start_background_task(watch)
```

`recheck()` finds the session as it is stored now and has your `identity_resolver` find the
user again: `flask.g` is empty for it, so that Flask-Login asks the database. Functions for
`before_request` are not called, those for `teardown_request` are. Afterwards
`g.session_assurance` is the evidence of this moment. It writes nothing to the audit log, and a
check that fails is no yes: it closes the connection, and the page
[comes back](#in-the-page).

**With sessions on the server**, a request has the session as it was when the request began,
and an extension that stores it again at the end can undo a sign-out. For a request that is a
WebSocket SessionArmor prevents that. For others, [use a registry](sessions.md#requests-that-outlast-their-session).

### Django

Each look reads the session as it is stored now, and its user. So a user who was
deactivated or deleted, or whose password was changed, loses the connection without any
code of yours. If something other than Django's `login()` signs your users in, override
`reload_user(request)` of the middleware to look them up; otherwise they are taken to be
as they were when the connection was opened.

**With an ASGI server** a stream ends as described. **With a WSGI server** (gunicorn,
waitress, mod_wsgi) each stream has a thread that waits for your generator, and nothing
can interrupt it. The stream ends when the generator next has something to send, which is
not sent. If it can be quiet for long, have it send a comment (`": \n\n"`) every few
seconds.

**A session that gets a new key is over for what was opened with the old one**, at the
next look. Django gives it one when the user signs in again, changes their password or
[proves another factor](step-up.md). An `EventSource` comes back by itself, with the new
cookie. The script below has a WebSocket come back too.

The answer to a request that signs a user in or out is sent to its end, also when it is
an event stream.

In a test that is a `TestCase`, everything happens in a transaction that no other thread
can see. Under ASGI a look would find no session there: use `TransactionTestCase` for the
tests of your streams and WebSockets, or set the interval to `None` for the others.

### WebSockets in Django

Django serves no WebSockets, so most sites have [Channels](https://channels.readthedocs.io/)
for them. Nothing in `MIDDLEWARE` runs for a WebSocket, and Channels' own stack loads the
session and the user without asking whether that session may still be used: a stolen cookie
that your pages refuse opens a WebSocket. `SessionSecurityWebSocketMiddleware` asks. Put it
around the router in `asgi.py`, where `AllowedHostsOriginValidator` and
`AuthMiddlewareStack` are now. It takes the place of both:

```python
import os

from channels.routing import ProtocolTypeRouter, URLRouter
from django.core.asgi import get_asgi_application
from django.urls import path

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "shop.settings")
django_application = get_asgi_application()  # before anything imports a model

from session_armor.adapters.django.websockets import SessionSecurityWebSocketMiddleware
from shop.consumers import ChatConsumer

application = ProtocolTypeRouter(
    {
        "http": django_application,
        "websocket": SessionSecurityWebSocketMiddleware(
            URLRouter([path("ws/chat/", ChatConsumer.as_asgi())])
        ),
    }
)
```

It verifies the session of a handshake as `SessionSecurityMiddleware` does for a request:
with the same settings, and with your subclass if `MIDDLEWARE` has one. It does that
without `SESSION_ARMOR_RECHECK_INTERVAL` too, once for each WebSocket. The browser gets a
403 and no WebSocket when

- **nobody is signed in**, unless you pass `allow_anonymous=True`;
- **the session cannot be used**: it has timed out, was ended, or is used by another client
  than the one it was bound to;
- **a [page of another site](#whose-pages-may-open-a-websocket) asks.** The rule is that of
  Django's CSRF protection: the page is of the scheme and the host of this site, or of one of
  `CSRF_TRUSTED_ORIGINS`. Behind a proxy Django has to know which scheme and host the
  browser used (`SECURE_PROXY_SSL_HEADER`, `USE_X_FORWARDED_HOST`), as it does for your
  forms.

On the [exempt paths](../README.md#customizing-session-security) of the middleware only the
last of the three holds, and their WebSockets are not closed. What pages of any site may open
belongs outside of this middleware.

A consumer finds the user in `self.scope["user"]`, the session in `self.scope["session"]`
and the evidence in `self.scope["state"]["session_assurance"]`. User and session are as
they were at the handshake. Do not save that session: it would undo what requests have
stored in it since.

`manage.py check --deploy` names the consumers that get a session nobody has looked at
(`session_armor.W031`). For that it imports your `ASGI_APPLICATION`, as the server does, and
follows it to the consumers behind Channels' own session middleware. It names consumers of
HTTP requests (`AsyncHttpConsumer`) too: `MIDDLEWARE` does not run for those either, and the
middleware above is for WebSockets alone. Answer such requests with a view instead. The
[event streams](#django) that views return end with their session.

## Whose pages may open a WebSocket

A browser lets a page of any site open a WebSocket to yours. It sends the cookies along that
`SameSite` does not hold back, and lets the page read what comes: CORS, which keeps a page
from reading the answers to its requests, does not apply to WebSockets, and `CORSMiddleware`
has no say in them. But the browser says in the `Origin` header of the handshake which site
the page is of. In Django the middleware above compares it, and in FastAPI, Starlette and
Flask SessionArmor does, for visitors too and without `recheck_interval`.

The page has to be of the scheme and host that the handshake was sent to. If your pages are
somewhere else, say where:

```python
app.add_middleware(
    SessionArmorMiddleware,
    guard=guard,
    identity_resolver=identity,
    websocket_origins=["https://app.example.com"],
)
```

`FlaskSessionArmor` has the same option. Write an origin as the browser sends it, without a
path:

- `"https://*.example.com"` is every subdomain of `example.com`, and not `example.com`. Whoever
  can put a page on one of them can open WebSockets as your users.
- `"http://localhost:5173"` is a development server that does not pass WebSockets on to the
  application itself, `"capacitor://localhost"` an app with a scheme of its own.
- `None` in place of the list is for the pages of any site. For single paths, name them in
  `exempt_paths`: nobody asks there, neither for an origin nor for a session.

A client that sends no `Origin` is no browser, and is asked for a session like everybody else.

**Behind a proxy** the application has to hear which host the browser asked for. nginx puts the
address of your server into the `Host` header instead, unless it is told
`proxy_set_header Host $http_host;`. With `$host`, which leaves the port out, it works for a
site on the usual port. The log names both origins when a page is refused, so it says what to
pass on or to list.

**Flask-Sock** has a check of its own, with `simple-websocket` 1.2 or later. Where you list
another site, that check needs the list as well, and there your own site has to be on it:
`app.config["SOCK_SERVER_OPTIONS"] = {"cors_allowed_origins": ["https://www.example.com",
"https://app.example.com"]}`. **Flask-SocketIO** answers handshakes before Flask hears of them,
and checks where they come from with its own `cors_allowed_origins`.

## When a handshake is refused

The browser gets a 403 and no WebSocket; in Flask it is a 401 unless the page is of another
site. A page cannot tell that from a connection that was cut. Both close with code 1006, so
have it [ask](#in-the-page) before it tries again.

If a user was signed in, the audit log has a
[`session.connection_refused`](sessions.md#audit-events) with the reason, and with the site
that asked when it was another one. Nothing else happens: a refused handshake ends no session
and signs nobody out. If the session is over, its next request ends it, because the answer to
that can take the cookie away from the browser.

## What each side sees

| Connection | The client | The application |
| --- | --- | --- |
| WebSocket | Closed with code 3000 and the reason `Session ended.` | The client has left: `receive_text()` raises `WebSocketDisconnect`, and so does the next `send_text()`. In Channels `disconnect(3000)` is called, and what is sent after that goes nowhere |
| Event stream | The response ends | The client has left: the generator is cancelled, or closed under WSGI |

So an application needs no code for it, and neither learns why the session is over. 3000 is
the code for [Unauthorized](https://www.iana.org/assignments/websocket/websocket.xhtml). Go
by it and not by the reason text, which daphne does not send. Why the session is over is in the
[audit log](sessions.md#audit-events): `session.connection_closed` has the `reason`, the
`connection` (`websocket` or `stream`), and the `uid`, `sid` and `ip_hash` of the session
that the connection was opened with.

Other responses are finished. A download that has begun is not cut off in the middle,
because it comes to an end by itself. The responses that have no end are those of the
media types `text/event-stream` and `multipart/x-mixed-replace`; name others with
`live_media_types` (`SESSION_ARMOR_LIVE_MEDIA_TYPES`).

A browser opens an `EventSource` again when it ends, now without a session. SessionArmor
lets an anonymous request through, so the route must refuse it: with
`Depends(require_trusted_session())` as above, in Flask with the decorator
`@armor.require_trusted_session()`, and in Django with `@require_trusted_session()`. The
browser gives up when the answer is not an event stream.

### In the page

A connection ends because its session is over, and just as well because the network was gone
or the server was started anew. The page need not find out which. After a moment it asks
whether its user is still signed in, at the [`status_path`](timeouts.md#ask-how-long-it-lasts),
and connects again or goes to the login page:

```js
let tries = 0;
let last = 0;

async function reconnect(connect) {
  // Up to 1, 2, 4 ... 60 seconds, and not every page at the same moment. When the
  // connection had lasted for a minute, it begins with a short pause again.
  if (Date.now() - last > 60_000) tries = 0;
  const longest = Math.min(2 ** tries, 60);
  tries += 1;
  await new Promise((done) => setTimeout(done, Math.random() * longest * 1000));
  last = Date.now();
  try {
    const answer = await fetch("/session");
    const session = await answer.json();
    if (session.signed_in) connect();
    else location.assign("/login");
  } catch {
    reconnect(connect); // The network is still gone.
  }
}

function chat() {
  const socket = new WebSocket(`wss://${location.host}/ws/chat/`);
  socket.addEventListener("message", (event) => show(event.data));
  socket.addEventListener("close", () => reconnect(chat));
}

function news() {
  const events = new EventSource("/events/");
  events.addEventListener("message", (event) => show(event.data));
  events.addEventListener("error", () => {
    // Otherwise the browser itself tries again.
    if (events.readyState === EventSource.CLOSED) reconnect(news);
  });
}
```

## An open connection is no activity

A page that is left open keeps its connections open, and opens them again when they are cut.
If that kept the session alive, no session would ever time out for want of activity. So
nothing of it counts: neither that a WebSocket is opened, which is so without
`recheck_interval` too, nor that an `EventSource` connects, nor an open connection, nor a
message on it, nor `armor.recheck()`. [Timeouts and activity](timeouts.md) says what does.

If people work in your application over a WebSocket alone, the page has to say now and then
that they are there. [The script that warns them](timeouts.md#warn-before-the-session-ends)
before their session ends does that as well.

The idle timeout of an open connection runs from the last activity of its session. A session
that is stored on the server has that time, as in Django. If the browser holds it, as in
FastAPI, Starlette and Flask, the registry has the time, up to `registry_touch_interval` late.
Without a registry nobody knows there about the other requests, so it runs from what was known
when the connection was opened.

## Decide about each message

Closing the connection answers whether the user is still signed in. Whether they may do
what a message asks is a question for each message, as it is for each request.
`websocket.state.session_assurance` (`self.scope["state"]["session_assurance"]` in a
consumer, `g.session_assurance` in Flask) is the evidence of the last look, so it is never
older than `recheck_interval`, and can be passed to the same policies.

AccessGate's `SessionAssurancePolicy` refuses evidence that is more than 30 seconds old.
Set `recheck_interval` to 20 or less, or its `max_verification_age` higher.

## With several processes

A session that ends in one process ends its connections there at once. The other
processes notice at their next look. If that is not soon enough, tell them: send the
subject over whatever they share (Redis, `NOTIFY` in PostgreSQL), and call this in each
process that receives it:

```python
guard.recheck_connections(subject)
```

In Django:

```python
from session_armor.adapters.django import sessions

sessions.recheck_connections(user)
```

It has the open connections of the user's sessions looked at now, and returns how many
there are. Each is closed if its session is over and left alone if it is not, so a message
too many does no harm. Call it as well after you have stored a later time for
`sessions_valid_after`. It can be called from any thread.

## In another framework

Ask `guard.evaluate_handshake()` before a WebSocket is accepted. It takes what
`guard.evaluate()` takes and changes nothing in the session, because the answer to a handshake
can store nothing in the browser:

```python
verdict = guard.evaluate_handshake(session, identity, client, foreign_origin=origin)
```

`origin` is the site of the page when it is none of yours, and `None` otherwise: comparing the
`Origin` header is up to you there. Such a handshake is refused whatever the session is like.

Then call `guard.recheck()` now and then while the connection is open, and close it when the
answer is no:

```python
import asyncio


async def watch(session, identity, client, close):
    failed = False
    while True:
        await asyncio.sleep(20)
        verdict = guard.recheck(session, identity, client)
        if verdict.ok:
            failed = False
        elif verdict.violation == "session_evaluation_error" and not failed:
            failed = True  # The database may be restarting: look once more.
        else:
            await close()
            return
```

It takes what `guard.evaluate()` took when the connection was opened, changes nothing and
writes nothing to the audit log. `session` can be a copy. Pass the identity as it is now,
not as it was then, if it can change.

## What it costs, and what happens when something fails

- Each open connection costs one lookup in the registry per interval: with 10,000
  connections and 20 seconds, about 500 a second. The looks are spread, so that
  they do not all come at once.
- In Django a look also reads the session and the user: three queries if all of it is in
  the database. An ASGI process has up to four more database connections for them, and
  with `CONN_MAX_AGE = 0` opens one for each look. Set `CONN_MAX_AGE`, or the interval
  higher, if you have many streams.
- One failed look is forgiven, because a database may be restarting, and is repeated. If it
  was made because the session was ended, that is within 5 seconds. When the second in a
  row fails too, the connection is closed with the reason `session_evaluation_error`, and
  the audit event is a warning. A look that takes more than 10 seconds has failed.
- A connection of an [impersonated session](impersonation.md) ends with the impersonation,
  and when the sessions of the user or of the actor are ended. Those that the actor had
  open before are closed too: in Django when the impersonation begins, otherwise at their
  next look.
- In FastAPI and Starlette it needs asyncio: under trio every connection of a signed-in user
  is refused with a `SessionConfigurationError`. It has been tried with uvicorn and
  hypercorn, in Django with daphne, gunicorn and waitress as well, and in Flask with its own
  server, gunicorn (threads and gevent) and waitress.

## What it does not do

- It asks where a page is from for WebSockets only. A page of another site can still send
  requests to yours: keep the session cookie at `SameSite=Lax` or `Strict`, and protect forms
  against forged requests as before. Flask sets no `SameSite` on its cookie unless you set
  `SESSION_COOKIE_SAMESITE`.
- It does not limit how many connections a user opens, or how large or frequent their
  messages are.
- It looks after connections that were opened with a session. One that was opened with a
  token in its address or its first message is yours to end when the token expires.
