# Connections that stay open

*New after 1.2.*

A WebSocket or an event stream is verified when it is opened, and can then stay
open for hours. The user signs out in another tab, a stolen session is ended, an
account is disabled: the connection goes on, and what the application sends over
it still goes to whoever opened it.

SessionArmor can look at the session again while the connection is open, and close
the connection when the session is over. That is off until you turn it on.

## Turn it on

In FastAPI and Starlette it is an option of the middleware:

```python
app.add_middleware(
    SessionArmorMiddleware,
    guard=guard,
    identity_resolver=identity,
    recheck_interval=20,  # seconds
)
```

Your WebSocket and streaming routes stay as they are. The connection is closed

- **at once**, when the session ends in the same process: the user signs out,
  `end_session()`, `end_all_sessions()` or `credential_changed()` is called, an
  identity provider sends a sign-out, the session limit ends the oldest session;
- **when the session times out**, at that moment;
- **within `recheck_interval` seconds** for everything else: the session was ended
  by another process, `sessions_valid_after` returns a later time, the claims
  have changed, or your `identity_resolver` returns `None` or another user.

This needs a [session registry](sessions.md) (`SessionGuard(config,
registry=...)`). Without one nobody can tell that a session was ended: only
timeouts, `sessions_valid_after`, the claims and the identity end a connection.

Your `identity_resolver` is called for each look, on the connection as it was when
it was opened. If it reads the user from the session, it finds the same user each
time. Have it ask the database when a disabled or deleted account must lose its
connections too; `evaluate_in_thread=True` covers the engine's own check and not the
resolver, so an `async` one is best for that.

## What each side sees

| Connection | The client | The application |
| --- | --- | --- |
| WebSocket | Closed with code 1008 and the reason `Session ended.` | The client has left: `receive_text()` raises `WebSocketDisconnect`, and so does the next `send_text()` |
| Event stream | The response ends | The client has left: the generator is cancelled |

So an application needs no code for it, and neither learns why the session is over.
The [audit log](sessions.md#audit-events) says that: `session.connection_closed` has the
`reason`, the `connection` (`websocket` or `stream`), and the `uid`, `sid` and
`ip_hash` of the session it was opened with.

Other responses are finished. A download that has begun is not cut off in the middle,
because it comes to an end by itself. The responses that have no end are those of the
media types `text/event-stream` and `multipart/x-mixed-replace`; name others with
`live_media_types`.

A browser opens an `EventSource` again when it ends, now without a session.
**SessionArmor lets an anonymous request through, so the route must refuse it**, for
example with `Depends(require_trusted_session())`. The browser gives up when the
answer is not a 200. In the page:

```js
socket.addEventListener("close", (event) => {
  if (event.code === 1008) location.assign("/login");
});
events.addEventListener("error", () => {
  if (events.readyState === EventSource.CLOSED) location.assign("/login");
});
```

## An open connection is no activity

A page that is left open keeps its connections open. If that kept the session alive, no
session would ever time out for want of activity. So neither an open connection nor a
message on it counts: only ordinary requests do.

If people work in your application over a WebSocket alone, have the page send a request
now and then while they do, well within the idle timeout:

```js
let active = false;
for (const kind of ["pointerdown", "keydown"]) {
  addEventListener(kind, () => { active = true; }, { passive: true });
}
setInterval(() => {
  if (active) fetch("/still-here", { method: "POST" });
  active = false;
}, 240_000);
```

The idle timeout of an open connection runs from the last request of its session, and
comes up to `registry_touch_interval` later than for a request, because that is how
exactly the registry knows. Without a registry nobody knows about the other requests,
so it runs from the request that opened the connection.

## Decide about each message

Closing the connection answers whether the user is still signed in. Whether they may do
what a message asks is a question for each message, as it is for each request.
`websocket.state.session_assurance` is the evidence of the last look, so it is never older
than `recheck_interval`, and can be passed to the same policies.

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

It has the open connections of the user's sessions looked at now, and returns how many
there are. Each is closed if its session is over and left alone if it is not, so a message
too many does no harm. Call it as well after you have stored a later time for
`sessions_valid_after`. It can be called from any thread.

## In another framework

Call `guard.recheck()` now and then while the connection is open, and close it when the
answer is no:

```python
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
- One failed look is forgiven, because a database may be restarting. When the second in a
  row fails too, the connection is closed with the reason `session_evaluation_error`, and
  the audit event is a warning. A look that takes more than 10 seconds has failed.
- A connection of an [impersonated session](impersonation.md) ends with the impersonation,
  and when the sessions of the user or of the actor are ended. Those that the actor had
  open before are closed at their next look.
- It needs asyncio: under trio every connection of a signed-in user is refused with a
  `SessionConfigurationError`. It has been tried with uvicorn and hypercorn.

## What it does not do

- **It does not check where a handshake comes from.** A page of another site can open a
  WebSocket to yours, and a browser sends cookies along unless they are `SameSite`.
  Keep the session cookie at `SameSite=Lax` or `Strict`, and compare the `Origin` header of
  a handshake with the origins you expect.
- It does not limit how many connections a user opens, or how large or frequent their
  messages are.
- It looks after connections that were opened with a session. One that was opened with a
  token in its address or its first message is yours to end when the token expires.
