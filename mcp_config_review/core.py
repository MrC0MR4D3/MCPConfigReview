"""Parse explicitly supplied configuration files, never start or connect to servers."""
from __future__ import annotations

import ipaddress
import json
import math
import re
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 1024 * 1024
MAX_DEPTH = 40
MAX_NODES = 20000
SECTIONS = ("mcpServers", "servers", "mcp_servers")
FIELDS = (
    ("command", "launcher"),
    ("args", "arguments"),
    ("env", "environment"),
    ("headers", "headers"),
    ("url", "endpoint"),
    ("tools", "tool_access"),
    ("cwd", "working_directory"),
    ("type", "transport"),
    ("sandboxEnabled", "sandbox_settings"),
    ("envFile", "environment_file"),
    ("enabled", "enabled_state"),
)
KNOWN = {key for key, _ in FIELDS}
SHELLS = {"sh", "bash", "zsh", "fish", "dash", "ksh", "cmd", "cmd.exe",
          "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
SENSITIVE = re.compile(r"(?i)(?:api[_-]?key|token|secret|password|passwd|credential|private[_-]?key|^authorization$|^cookie$|^set-cookie$)")
REFERENCE = re.compile(r"^(?:\$\{(?:env:|input:)?[A-Za-z_][A-Za-z0-9_.-]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)$")
ABSENT = object()


class ConfigError(ValueError):
    """A config cannot be parsed reliably. Messages never contain input values."""


def _unique(items):
    data = {}
    for key, value in items:
        if key in data:
            raise ConfigError("duplicate JSON key")
        data[key] = value
    return data


def _reject_constant(_):
    raise ConfigError("nonfinite JSON number")


def _check_shape(root):
    pending = [(root, 0)]
    count = 0
    while pending:
        value, depth = pending.pop()
        count += 1
        if count > MAX_NODES or depth > MAX_DEPTH:
            raise ConfigError("configuration exceeds structural limits")
        if isinstance(value, dict):
            pending.extend((x, depth + 1) for x in value.values())
        elif isinstance(value, list):
            pending.extend((x, depth + 1) for x in value)
        elif isinstance(value, float) and not math.isfinite(value):
            raise ConfigError("nonfinite configuration number")
        elif not isinstance(value, (str, int, float, bool, type(None))):
            raise ConfigError("unsupported scalar type")


def load_config(path: Path) -> dict:
    try:
        if not path.is_file():
            raise ConfigError("configuration is not a regular file")
        with path.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ConfigError("configuration exceeds 1 MiB")
        source = raw.decode("utf-8-sig")
        if path.suffix.lower() == ".toml":
            data = tomllib.loads(source)
        elif path.suffix.lower() == ".json":
            data = json.loads(source, object_pairs_hook=_unique, parse_constant=_reject_constant)
        else:
            raise ConfigError("expected a .json or .toml file")
    except ConfigError:
        raise
    except (OSError, UnicodeError, ValueError, RecursionError):
        # Parser errors can include a secret or local path. Never echo them.
        raise ConfigError("configuration could not be read or parsed") from None
    if not isinstance(data, dict):
        raise ConfigError("configuration root must be an object")
    _check_shape(data)
    present = [key for key in SECTIONS if key in data]
    if len(present) != 1:
        raise ConfigError("expected exactly one supported MCP server section")
    servers = data[present[0]]
    if not isinstance(servers, dict):
        raise ConfigError("MCP server section must be an object")
    for name, item in servers.items():
        if not name or not isinstance(item, dict):
            raise ConfigError("invalid server entry")
        for key in ("command", "url", "cwd", "type"):
            if key in item and (not isinstance(item[key], str) or not item[key].strip()):
                raise ConfigError("invalid server field type")
        for key in ("args", "tools"):
            if key in item and (not isinstance(item[key], list) or
                                not all(isinstance(x, str) for x in item[key])):
                raise ConfigError("invalid server list field")
        for key in ("env", "headers"):
            if key in item and (not isinstance(item[key], dict) or
                                not all(isinstance(x, str) for x in item[key].values())):
                raise ConfigError("invalid server map field")
        if "command" in item and "url" in item:
            raise ConfigError("ambiguous local and remote transport")
        if "command" not in item and "url" not in item:
            raise ConfigError("server has no command or URL")
    return servers


def _equal(a, b):
    """Structural equality: booleans are not integers, list order matters."""
    if a is ABSENT or b is ABSENT:
        return a is b
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_equal(x, y) for x, y in zip(a, b))
    return a == b


def _loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def _literal(value):
    return bool(value.strip()) and not REFERENCE.fullmatch(value.strip())


def risk_flags(settings):
    flags = set()
    command = settings.get("command", "")
    if command:
        executable = re.split(r"[/\\]", command.strip().strip('"'))[-1].casefold()
        if executable in SHELLS:
            flags.add("REVIEW_SHELL_LAUNCHER")
        if settings.get("sandboxEnabled") is False:
            flags.add("REVIEW_EXPLICIT_SANDBOX_DISABLED")
    url = settings.get("url", "")
    if url:
        try:
            endpoint = urlsplit(url)
            host = endpoint.hostname
            # Accessing port also validates malformed ports.
            _ = endpoint.port
            if endpoint.scheme not in ("http", "https") or not host:
                flags.add("REVIEW_URL_FORMAT")
            elif endpoint.scheme == "http" and not _loopback(host):
                flags.add("REVIEW_HTTP_NON_LOOPBACK")
            if endpoint.username is not None or endpoint.password is not None:
                flags.add("REVIEW_URL_USERINFO")
            if endpoint.query:
                flags.add("REVIEW_URL_QUERY")
        except ValueError:
            flags.add("REVIEW_URL_FORMAT")
    for key, value in settings.get("env", {}).items():
        if SENSITIVE.search(key) and _literal(value):
            flags.add("REVIEW_LITERAL_SENSITIVE_ENV")
    for key, value in settings.get("headers", {}).items():
        val = value.strip()
        if val.casefold().startswith("bearer "):
            val = val[7:].strip()
        if SENSITIVE.search(key) and _literal(val):
            flags.add("REVIEW_LITERAL_SENSITIVE_HEADER")
    if "*" in settings.get("tools", []):
        flags.add("REVIEW_WILDCARD_TOOLS")
    if "envFile" in settings:
        flags.add("REVIEW_ENVIRONMENT_FILE")
    return sorted(flags)


def _changed_fields(old, new):
    changed = [label for key, label in FIELDS if not _equal(old.get(key, ABSENT), new.get(key, ABSENT))]
    other_old = {k: v for k, v in old.items() if k not in KNOWN}
    other_new = {k: v for k, v in new.items() if k not in KNOWN}
    if not _equal(other_old, other_new):
        changed.append("other_settings")
    return changed


def review(before, after):
    """Value-free summary. Inputs are loaded/validated by load_config."""
    counts = {key: 0 for key in ("added", "removed", "changed", "unchanged")}
    entries = []
    for index, name in enumerate(sorted(set(before) | set(after)), 1):
        old = before.get(name)
        new = after.get(name)
        if old is None:
            status = "added"
        elif new is None:
            status = "removed"
        elif _equal(old, new):
            status = "unchanged"
        else:
            status = "changed"
        counts[status] += 1
        flags_before = risk_flags(old) if old is not None else []
        flags_after = risk_flags(new) if new is not None else []
        entries.append({
            "server": index, "status": status,
            "changed_fields": _changed_fields(old or {}, new or {}) if status != "unchanged" else [],
            "flags_before": flags_before, "flags_after": flags_after,
            "new_flags": sorted(set(flags_after) - set(flags_before)),
        })
    return {"format_version": 1, "summary": counts, "entries": entries,
            "values_included": False, "runtime_scanned": False}


def needs_review(report):
    summary = report["summary"]
    return any(summary[k] for k in ("added", "removed", "changed")) or any(
        e["flags_after"] for e in report["entries"]
    )
