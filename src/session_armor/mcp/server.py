from __future__ import annotations

import io
import json
import math
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

PROTOCOL_VERSION = "2025-06-18"
CONTRACT_PATH = Path(__file__).with_name("agent-contract.json")
MAX_MESSAGE_CHARS = 1_100_000
MAX_JSON_NUMBER_CHARS = 256
MAX_ERROR_DETAIL_CHARS = 200
# Django settings review_settings reads besides SessionArmor's own.
DJANGO_REVIEW_SETTINGS = frozenset(
    {
        "MIDDLEWARE",
        "SECRET_KEY",
        "SECRET_KEY_FALLBACKS",
        "SESSION_ENGINE",
        "SESSION_COOKIE_SECURE",
        "SESSION_COOKIE_HTTPONLY",
        "SESSION_COOKIE_SAMESITE",
        # Read only with SESSION_ARMOR_NIST_AAL, for the cookie's prefix and lifetime.
        "SESSION_COOKIE_NAME",
        "SESSION_COOKIE_PATH",
        "SESSION_COOKIE_DOMAIN",
        "SESSION_COOKIE_AGE",
        "SESSION_EXPIRE_AT_BROWSER_CLOSE",
        "SESSION_SAVE_EVERY_REQUEST",
        "SECURE_PROXY_SSL_HEADER",
        "USE_X_FORWARDED_HOST",
    }
)
# Only these packages' middleware and session engines are imported while
# reviewing: a dotted path from a request must never import arbitrary installed
# code.
REVIEW_IMPORT_PREFIXES = ("django.", "session_armor.")
ASSUMED_MIDDLEWARE = (
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "session_armor.adapters.django.SessionSecurityMiddleware",
)
_IN_MEMORY_REGISTRIES = (
    "session_armor.registry.InMemorySessionRegistry",
    "session_armor.InMemorySessionRegistry",
)
PLACEHOLDER_KEY = "placeholder-key-of-thirty-2-bytes"[:32]
PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
JSON_TYPES: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "array": (list,),
    "object": (dict,),
    "boolean": (bool,),
    "integer": (int,),
    "number": (int, float),
}


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Unsupported JSON constant: {value}")


def _reject_duplicate_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"Duplicate JSON object key: {key}")
        value[key] = item
    return value


def _parse_json_integer(value: str) -> int:
    if len(value) > MAX_JSON_NUMBER_CHARS:
        raise ValueError("JSON integer exceeds the digit limit.")
    return int(value)


def _parse_json_float(value: str) -> float:
    if len(value) > MAX_JSON_NUMBER_CHARS:
        raise ValueError("JSON number exceeds the digit limit.")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("JSON numbers must be finite.")
    return number


def parse_message(document: str) -> object:
    if not isinstance(document, str):
        raise TypeError("MCP messages must be strings.")
    if len(document) > MAX_MESSAGE_CHARS:
        raise ValueError("MCP message exceeds the size limit.")
    try:
        document.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError("MCP messages must be valid UTF-8.") from error
    return json.loads(
        document,
        parse_constant=_reject_json_constant,
        parse_float=_parse_json_float,
        parse_int=_parse_json_integer,
        object_pairs_hook=_reject_duplicate_json_object,
    )


def load_contract() -> dict[str, Any]:
    with CONTRACT_PATH.open("r", encoding="utf-8") as handle:
        return cast(dict[str, Any], json.load(handle))


def compact_json(value: Any) -> str:
    # ASCII output is valid UTF-8 under any locale and keeps lone surrogates as escapes.
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def pretty_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2)


def write_message(message: dict[str, Any]) -> None:
    try:
        document = compact_json(message)
    except (RecursionError, TypeError, ValueError):
        request_id = message.get("id")
        if isinstance(request_id, bool) or not isinstance(request_id, str | int):
            request_id = None
        document = compact_json(error(request_id, -32603, "Internal error"))
    sys.stdout.write(document + "\n")
    sys.stdout.flush()


def result(request_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": payload}


def error(request_id: Any, code: int, message: str, data: Any | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        body["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": body}


def list_resources(contract: dict[str, Any]) -> dict[str, Any]:
    offering_id = contract["offering"]["id"]
    resources = [
        {
            "uri": f"opensource://{offering_id}/agent-contract",
            "name": "agent-contract",
            "title": "Full Agent Contract",
            "description": "The complete public MCP operating contract for this open-source offering.",
            "mimeType": "application/json",
        }
    ]
    for resource in contract.get("resources", []):
        resources.append(
            {
                "uri": resource["uri"],
                "name": resource.get("name", resource["uri"].rsplit("/", 1)[-1]),
                "title": resource.get("title", resource.get("name", resource["uri"])),
                "description": resource.get("description", ""),
                "mimeType": resource.get("mimeType", "application/json"),
            }
        )
    return {"resources": resources}


def read_resource(contract: dict[str, Any], uri: str) -> dict[str, Any]:
    offering_id = contract["offering"]["id"]
    if uri == f"opensource://{offering_id}/agent-contract":
        return {
            "contents": [
                {"uri": uri, "mimeType": "application/json", "text": pretty_json(contract)}
            ]
        }

    for resource in contract.get("resources", []):
        if resource.get("uri") == uri:
            text = resource.get("content")
            if text is None:
                text = pretty_json(resource.get("data", resource))
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": resource.get("mimeType", "application/json"),
                        "text": text if isinstance(text, str) else pretty_json(text),
                    }
                ]
            }
    raise KeyError(uri)


def list_tools(contract: dict[str, Any]) -> dict[str, Any]:
    tools = []
    for tool in contract.get("tools", []):
        tools.append(
            {
                "name": tool["name"],
                "title": tool.get("title", tool["name"].replace("_", " ").title()),
                "description": tool.get("description", ""),
                "inputSchema": tool.get("inputSchema", {"type": "object", "properties": {}}),
                **({"outputSchema": tool["outputSchema"]} if "outputSchema" in tool else {}),
                "annotations": tool.get("annotations", {}),
            }
        )
    return {"tools": tools}


def _shorten(value: object) -> str:
    text = str(value)
    if len(text) > MAX_ERROR_DETAIL_CHARS:
        return text[:MAX_ERROR_DETAIL_CHARS] + "..."
    return text


def _has_json_type(value: Any, expected: str) -> bool:
    if isinstance(value, bool):
        return expected == "boolean"
    # An integer argument must be a JSON integer: 2.0 is a float, as the library's own
    # settings checks and the other Tunet MCP servers treat it.
    return isinstance(value, JSON_TYPES[expected])


def _check_value(value: Any, schema: Mapping[str, Any], where: str) -> None:
    """Check *value* against the JSON Schema keywords the contracts use."""
    expected = schema.get("type")
    if expected in JSON_TYPES and not _has_json_type(value, expected):
        raise TypeError(f"{where} must be of type {expected}")
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError(f"{where} must be one of {', '.join(map(str, schema['enum']))}")
    if expected == "array" and isinstance(schema.get("items"), Mapping):
        for index, item in enumerate(value):
            _check_value(item, schema["items"], f"{where}[{index}]")


def check_tool_arguments(tool: Mapping[str, Any], arguments: Mapping[str, Any]) -> None:
    """Enforce a tool's inputSchema: required arguments, types and enums."""
    schema = tool.get("inputSchema", {})
    missing = [name for name in schema.get("required", []) if name not in arguments]
    if missing:
        raise ValueError(f"missing required arguments: {', '.join(missing)}")
    for name, spec in schema.get("properties", {}).items():
        if name in arguments:
            _check_value(arguments[name], spec, f"argument {name}")


def render_prompt(prompt: Mapping[str, Any], arguments: Mapping[str, Any]) -> str:
    """Fill the template in one pass, so argument values are never substituted again."""
    declared = {argument["name"]: argument for argument in prompt.get("arguments", [])}
    unknown = [name for name in arguments if name not in declared]
    if unknown:
        raise ValueError(f"unknown prompt arguments: {_shorten(', '.join(unknown))}")
    missing = [
        name
        for name, argument in declared.items()
        if argument.get("required") and name not in arguments
    ]
    if missing:
        raise ValueError(f"missing required prompt arguments: {', '.join(missing)}")
    for name, value in arguments.items():
        if not isinstance(value, str):
            raise TypeError(f"prompt argument {name} must be a string")
    return PLACEHOLDER.sub(
        lambda match: arguments.get(match.group(1), match.group(0)),
        prompt.get("template", ""),
    )


def _tool_error(message: str) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": message}],
        "structuredContent": {"errors": [message]},
        "isError": True,
    }


def _resource_data(contract: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    offering_id = contract["offering"]["id"]
    for resource in contract.get("resources", []):
        if resource.get("uri") == f"opensource://{offering_id}/{name}":
            return cast(Mapping[str, Any], resource.get("data", {}))
    return {}


def _reference_result(contract: Mapping[str, Any], arguments: dict[str, Any]) -> dict[str, Any]:
    """Look up one topic, or one entry of it, in the contract's reference tables."""

    reference = _resource_data(contract, "reference")
    topic = arguments.get("topic")
    entries = reference.get(topic) if isinstance(topic, str) else None
    if not isinstance(entries, Mapping):
        raise ValueError(f"topic must be one of {', '.join(sorted(reference))}")
    name = arguments.get("name")
    if name is None:
        return {
            "content": [
                {
                    "type": "text",
                    "text": f"{topic}: {', '.join(entries)}. Pass name for one entry.",
                }
            ],
            "structuredContent": {"topic": topic, "names": list(entries), "entries": entries},
            "isError": False,
        }
    entry = entries.get(name)
    if entry is None:
        return _tool_error(
            f"No {topic} entry named {_shorten(name)}. Known names: {', '.join(entries)}"
        )
    text = entry if isinstance(entry, str) else pretty_json(entry)
    if isinstance(entry, Mapping) and isinstance(entry.get("code"), str):
        text = f"{entry.get('summary', name)}\n\n{entry['code']}"
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": {"topic": topic, "name": name, "entry": entry},
        "isError": False,
    }


def _reviewable_middleware(value: object, notes: list[str]) -> list[str | None]:
    """Keep each entry's position; import only Django's and SessionArmor's own."""

    if not isinstance(value, list):
        raise TypeError("MIDDLEWARE must be a list of dotted paths.")
    entries: list[str | None] = []
    skipped = 0
    for entry in value:
        if isinstance(entry, str) and entry.startswith(REVIEW_IMPORT_PREFIXES):
            entries.append(entry)
        else:
            entries.append(None)
            skipped += 1
    if skipped:
        notes.append(
            f"{skipped} MIDDLEWARE entries outside django.* and session_armor.* were not "
            "imported. Their positions were kept, but a SessionSecurityMiddleware or "
            "GateMiddleware subclass of your own is not recognised here: run "
            "manage.py check in the project for those."
        )
    return entries


def _review_result(contract: Mapping[str, Any], arguments: dict[str, Any]) -> dict[str, Any]:
    """Run SessionArmor's Django system checks over settings the caller supplies."""

    given = arguments.get("settings")
    if not isinstance(given, Mapping):
        raise TypeError("argument settings must be of type object")
    known = set(_resource_data(contract, "public-apis").get("settings", ()))
    reviewable = known | DJANGO_REVIEW_SETTINGS
    unknown = sorted(str(name) for name in given if name not in reviewable)
    if unknown:
        return _tool_error(
            "These are not settings SessionArmor reads, so nothing was reviewed: "
            f"{_shorten(', '.join(unknown))}. Check the spelling, and pass only "
            "SESSION_ARMOR_* settings and " + ", ".join(sorted(DJANGO_REVIEW_SETTINGS)) + "."
        )
    try:
        import django
        from django.conf import settings
        from django.test.utils import override_settings
    except ImportError:
        return _tool_error(
            'review_settings needs Django in this environment: pip install "SessionArmor[django]".'
        )
    if not settings.configured:
        # A private, minimal configuration: the caller's project is never loaded.
        settings.configure(
            SECRET_KEY=PLACEHOLDER_KEY,
            INSTALLED_APPS=[
                "django.contrib.contenttypes",
                "django.contrib.auth",
                "django.contrib.sessions",
            ],
        )
        django.setup()
    from ..adapters.django import checks

    values = {str(name): value for name, value in given.items()}
    notes: list[str] = []
    try:
        if "MIDDLEWARE" in values:
            values["MIDDLEWARE"] = _reviewable_middleware(values["MIDDLEWARE"], notes)
        else:
            values["MIDDLEWARE"] = list(ASSUMED_MIDDLEWARE)
            notes.append("MIDDLEWARE was not given, so middleware order was not reviewed.")
        engine = values.get("SESSION_ENGINE", "django.")
        if not isinstance(engine, str) or not engine.startswith(REVIEW_IMPORT_PREFIXES):
            values["SESSION_ENGINE"] = ""
            notes.append(
                "SESSION_ENGINE is outside django.* and session_armor.*, so it was not "
                "imported: whether it stores session keys was not reviewed."
            )
        if values.get("SESSION_ARMOR_REGISTRY") in _IN_MEMORY_REGISTRIES:
            # SessionArmor's own class: nothing of the caller's is imported.
            from ..registry import InMemorySessionRegistry

            values["SESSION_ARMOR_REGISTRY"] = InMemorySessionRegistry()
        elif (
            isinstance(values.get("SESSION_ARMOR_REGISTRY"), str)
            and values["SESSION_ARMOR_REGISTRY"]
        ):
            # A dotted path would be imported by the checks. Review the other
            # registry settings against a stand-in instead.
            from ..registry import SessionRecord

            class _StandInRegistry:
                def add(self, record: SessionRecord) -> None: ...
                def get(self, subject: str, session_identifier: str) -> None: ...
                def touch(self, subject: str, session_identifier: str, seen_at: float) -> None: ...
                def remove(self, subject: str, session_identifier: str) -> bool:
                    return False

                def records(self, subject: str) -> tuple[SessionRecord, ...]:
                    return ()

            values["SESSION_ARMOR_REGISTRY"] = _StandInRegistry()
            notes.append(
                "SESSION_ARMOR_REGISTRY names a class, which was not imported: whether it "
                "exists and is a session registry was not reviewed."
            )
        if not values.get("SECRET_KEY"):
            # Django refuses to run without one, so a project always has it.
            values["SECRET_KEY"] = PLACEHOLDER_KEY
            notes.append(
                "SECRET_KEY was not given, so its length was not reviewed. Never send a "
                "real key: a placeholder of the same length is enough."
            )
        with override_settings(**values):
            for name in sorted(reviewable - values.keys()):
                if hasattr(settings, name):
                    delattr(settings, name)
            messages = [*checks.check_configuration(), *checks.check_deployment()]
    except Exception as error:
        return _tool_error(f"The settings could not be reviewed: {type(error).__name__}.")
    findings = sorted(
        (
            {
                "id": message.id,
                "level": "error" if message.level >= 40 else "warning",
                "message": message.msg,
                "hint": message.hint,
            }
            for message in messages
        ),
        key=lambda finding: (finding["level"], str(finding["id"])),
    )
    errors = sum(1 for finding in findings if finding["level"] == "error")
    text = (
        f"Reviewed {len(given)} setting(s): {errors} error(s), "
        f"{len(findings) - errors} warning(s). Errors break or bypass SessionArmor; "
        "warnings are deployment advice. Keys are never returned."
    )
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": {
            "findings": findings,
            "errorCount": errors,
            "warningCount": len(findings) - errors,
            "notes": notes,
            "errors": [],
        },
        "isError": False,
    }


def call_tool(contract: dict[str, Any], name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    for tool in contract.get("tools", []):
        if tool.get("name") == name:
            check_tool_arguments(tool, arguments)
            if name == "get_reference":
                return _reference_result(contract, arguments)
            if name == "review_settings":
                return _review_result(contract, arguments)
            structured = {
                "offering": contract["offering"],
                "tool": tool,
                "arguments": arguments,
                "executionMode": tool.get("executionMode", "contract"),
                "access": contract.get("publicAccess", {}),
                "security": contract.get("security", {}),
            }
            text = (
                f"{tool.get('title', name)} is available for {contract['offering']['name']}.\n\n"
                f"Execution mode: {structured['executionMode']}\n"
                f"Purpose: {tool.get('description', '')}\n\n"
                "Use the structured content to map the request to public docs, package APIs, "
                "MCP tools, CLI commands, browser-visible docs, safety rules, and verification steps. "
                "The tool returns this contract's guidance and your arguments; it does not run "
                "SessionArmor or generate code."
            )
            return {
                "content": [{"type": "text", "text": text}],
                "structuredContent": structured,
                "isError": False,
            }
    raise KeyError(name)


def list_prompts(contract: dict[str, Any]) -> dict[str, Any]:
    return {
        "prompts": [
            {
                "name": prompt["name"],
                "title": prompt.get("title", prompt["name"].replace("_", " ").title()),
                "description": prompt.get("description", ""),
                "arguments": prompt.get("arguments", []),
            }
            for prompt in contract.get("prompts", [])
        ]
    }


def get_prompt(contract: dict[str, Any], name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    for prompt in contract.get("prompts", []):
        if prompt.get("name") == name:
            text = render_prompt(prompt, arguments)
            return {
                "description": prompt.get("description", ""),
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            }
    raise KeyError(name)


def handle(message: object, contract: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(message, Mapping):
        return error(None, -32600, "Invalid Request")
    is_notification = "id" not in message
    request_id = message.get("id")
    method = message.get("method")
    if not is_notification and (
        isinstance(request_id, bool) or not isinstance(request_id, str | int)
    ):
        return error(None, -32600, "Invalid Request")
    if message.get("jsonrpc") != "2.0":
        return None if is_notification else error(request_id, -32600, "Invalid Request")
    if not isinstance(method, str) or not method:
        return None if is_notification else error(request_id, -32600, "Invalid Request")
    raw_params = message.get("params", {})
    if raw_params is None:
        raw_params = {}
    if not isinstance(raw_params, Mapping):
        return None if is_notification else error(request_id, -32602, "Invalid params")
    params = cast(Mapping[str, Any], raw_params)

    try:
        if method == "initialize":
            response = result(
                request_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {
                        "resources": {"listChanged": False},
                        "tools": {"listChanged": False},
                        "prompts": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": contract["server"]["name"],
                        "title": contract["server"].get("title", contract["offering"]["name"]),
                        "version": contract["server"]["version"],
                    },
                    "instructions": contract.get("instructions", ""),
                },
            )
        elif method == "ping":
            response = result(request_id, {})
        elif method == "resources/list":
            response = result(request_id, list_resources(contract))
        elif method == "resources/read":
            uri = params["uri"]
            if not isinstance(uri, str):
                raise TypeError("uri must be a string")
            response = result(request_id, read_resource(contract, uri))
        elif method == "tools/list":
            response = result(request_id, list_tools(contract))
        elif method == "tools/call":
            name = params["name"]
            arguments = params.get("arguments", {})
            if arguments is None:
                arguments = {}
            if not isinstance(name, str) or not isinstance(arguments, Mapping):
                raise TypeError("tool name and arguments have invalid types")
            response = result(request_id, call_tool(contract, name, dict(arguments)))
        elif method == "prompts/list":
            response = result(request_id, list_prompts(contract))
        elif method == "prompts/get":
            name = params["name"]
            arguments = params.get("arguments", {})
            if arguments is None:
                arguments = {}
            if not isinstance(name, str) or not isinstance(arguments, Mapping):
                raise TypeError("prompt name and arguments have invalid types")
            response = result(request_id, get_prompt(contract, name, dict(arguments)))
        else:
            response = error(request_id, -32601, f"Method not found: {_shorten(method)}")
    except (KeyError, TypeError, ValueError) as exc:
        response = error(request_id, -32602, f"Unknown or invalid parameter: {_shorten(exc)}")
    except Exception as exc:  # pragma: no cover - defensive protocol boundary
        response = error(request_id, -32603, "Internal error", {"detail": type(exc).__name__})
    return None if is_notification else response


def main() -> None:
    contract = load_contract()
    if isinstance(sys.stdin, io.TextIOWrapper):
        # MCP stdio is UTF-8 whatever the locale; parse_message rejects undecodable bytes.
        sys.stdin.reconfigure(encoding="utf-8", errors="surrogateescape")
    while True:
        line = sys.stdin.readline(MAX_MESSAGE_CHARS + 1)
        if not line:
            break
        if len(line) > MAX_MESSAGE_CHARS:
            while line and not line.endswith("\n"):
                line = sys.stdin.readline(MAX_MESSAGE_CHARS + 1)
            write_message(error(None, -32700, "Message exceeds the size limit"))
            continue
        if not line.strip():
            continue
        try:
            message = parse_message(line)
        except (json.JSONDecodeError, RecursionError, TypeError, ValueError) as exc:
            write_message(error(None, -32700, "Parse error", {"detail": _shorten(exc)}))
            continue
        response = handle(message, contract)
        if response is not None:
            write_message(response)


if __name__ == "__main__":
    main()
