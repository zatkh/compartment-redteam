"""Validate bounded source-review jobs without network access."""

import re
from urllib.parse import urlsplit


ROLES = {
    "code-analysis": "Trace untrusted inputs, validation, callers and failure paths to the deciding check.",
    "logic-analysis": "Model identities, ownership, state transitions, lifecycle, concurrency and cross-component assumptions.",
    "fuzzing": "Find harness and oracle gaps; propose bounded tests only. Never execute anything or write an exploit.",
    "refutation": "Seek counterevidence: a deciding check, binding point or unreachable path that defeats each candidate.",
}
WORKFLOWS = ("independent-review-v1", "hunt-refute-v1", "cell-portfolio-v1")


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", value):
        raise ValueError(f"Invalid identifier: {value}")
    return value


def integer(value, maximum, name):
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"Invalid {name}")
    return value


def fields(value, allowed, name):
    if not isinstance(value, dict) or set(value) - set(allowed):
        raise ValueError(f"Invalid or unknown {name} field")


def endpoint(value):
    if not isinstance(value, str) or any(character.isspace() or ord(character) < 32 for character in value):
        raise ValueError("Invalid endpoint")
    parsed = urlsplit(value)
    loopback = parsed.hostname in ("localhost", "127.0.0.1", "::1")
    if (not parsed.hostname or parsed.username is not None or parsed.password is not None
            or "?" in value or "#" in value or "\\" in value
            or parsed.scheme not in ("http", "https") or (parsed.scheme == "http" and not loopback)):
        raise ValueError("Endpoint must be credential-free HTTPS (HTTP allowed only on loopback)")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return parsed.scheme, parsed.hostname, port, loopback


def source_path(value):
    if (not isinstance(value, str) or not value or any(char in value for char in "\\:~\x00")
            or any(not part or part.startswith(".") or part in ("node_modules", "vendor") for part in value.split("/"))
            or re.search(r"\.(pem|key|p12|pfx|jks|keystore)$", value, re.I)):
        raise ValueError(f"Excluded source path: {value}")
    return value


def selection(value):
    if isinstance(value, str):
        return {"path": source_path(value), "start": None, "end": None}
    fields(value, ("path", "lines"), "source selection")
    lines = value.get("lines")
    if not isinstance(lines, list) or len(lines) != 2:
        raise ValueError("Expected source lines [start, end]")
    start, end = [integer(line, 1_000_000, "source line") for line in lines]
    if end < start:
        raise ValueError("Source line range is reversed")
    return {"path": source_path(value.get("path")), "start": start, "end": end}


def model(config, alias):
    identifier(alias)
    value = config.get("models", {}).get(alias)
    fields(value, ("model", "family", "endpoint", "api_key_env"), "model")
    name, family, key = value.get("model"), value.get("family"), value.get("api_key_env")
    if not isinstance(name, str) or not name.strip() or len(name) > 200:
        raise ValueError("Model ID is required")
    if not isinstance(family, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", family):
        raise ValueError("Model family is required")
    *_, loopback = endpoint(value.get("endpoint"))
    if key is not None and (not isinstance(key, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]*_(API_KEY|TOKEN)", key)):
        raise ValueError("api_key_env must name an environment variable ending in _API_KEY or _TOKEN")
    if key is None and not loopback:
        raise ValueError("Remote endpoints require api_key_env")
    return {"alias": alias, "model": name, "family": family, "endpoint": value["endpoint"], "api_key_env": key}


def expand_group(config, group_id, cell):
    identifier(group_id)
    group = config.get("groups", {}).get(group_id)
    if not isinstance(group, dict) or not group:
        raise ValueError(f"Unknown or empty group: {group_id}")
    members = []
    for role, assignments in group.items():
        if role not in ROLES or not isinstance(assignments, list) or not assignments:
            raise ValueError(f"Invalid role assignment: {role}")
        for index, assignment in enumerate(assignments, 1):
            if isinstance(assignment, str):
                alias, attempts = assignment, 1
            else:
                fields(assignment, ("model", "attempts"), "member")
                alias = assignment.get("model")
                attempts = integer(assignment.get("attempts", 1), 5, "attempts")
            resolved = model(config, alias)
            for attempt in range(1, attempts + 1):
                suffix = f"-a{attempt}" if attempts > 1 else ""
                members.append({"id": f"{cell}{role}-{index}{suffix}", "cell": cell.rstrip("-") or group_id,
                                "role": role, **resolved})
    return members


def validate_team_config(config, job_id):
    identifier(job_id)
    fields(config, ("schema_version", "models", "groups", "jobs"), "team configuration")
    if type(config.get("schema_version")) is not int or config["schema_version"] != 1:
        raise ValueError("Expected team schema_version 1")
    for section in ("models", "groups", "jobs"):
        if not isinstance(config.get(section), dict):
            raise ValueError(f"Expected {section} object")
    job = config["jobs"].get(job_id)
    if not isinstance(job, dict):
        raise ValueError("Unknown job")
    if "extends" in job:
        base = config["jobs"].get(identifier(job["extends"]))
        if not isinstance(base, dict) or "extends" in base:
            raise ValueError("A job may extend one existing non-inherited job")
        original = job
        job = {**base, **job}
        del job["extends"]
        if "groups" in original and "group" not in original:
            job.pop("group", None)
        if "group" in original and "groups" not in original:
            job.pop("groups", None)
    fields(job, ("target", "mode", "group", "groups", "workflow", "files", "focus", "max_output_tokens", "timeout_seconds"), "job")
    if job.get("mode") != "source" or not isinstance(job.get("target"), str) or not job["target"].strip():
        raise ValueError("Job requires a target and mode source")
    workflow = job.get("workflow")
    if workflow not in WORKFLOWS:
        raise ValueError("Unknown workflow")
    cells = workflow == "cell-portfolio-v1"
    groups = job.get("groups") if cells else [job.get("group")]
    if cells:
        if ("group" in job or not isinstance(groups, list) or not 2 <= len(groups) <= 4
                or any(not isinstance(group, str) for group in groups) or len(set(groups)) != len(groups)):
            raise ValueError("cell-portfolio-v1 needs 2-4 distinct groups and no group")
    elif "groups" in job:
        raise ValueError("This workflow needs one group")
    files = job.get("files")
    if not isinstance(files, list) or not 1 <= len(files) <= 40:
        raise ValueError("Select 1-40 source selections")
    files = [selection(entry) for entry in files]
    if len({(entry["path"], entry["start"], entry["end"]) for entry in files}) != len(files):
        raise ValueError("Duplicate source selection")
    focus = job.get("focus")
    if not isinstance(focus, str) or not focus.strip() or len(focus) > 4000:
        raise ValueError("Job requires a bounded focus")
    members = [member for group in groups for member in expand_group(config, group, f"{group}-" if cells else "")]
    producers = [member for member in members if member["role"] != "refutation"]
    refuters = [member for member in members if member["role"] == "refutation"]
    if not producers or len(members) > 12:
        raise ValueError("A job needs producers and at most twelve model calls")
    if workflow == "hunt-refute-v1":
        families = {member["family"] for member in producers}
        if not refuters or any(member["family"] in families for member in refuters):
            raise ValueError("Refuters must come from model families that produce no candidates")
    elif refuters:
        raise ValueError("Refutation members require hunt-refute-v1")
    origins = {}
    for member in members:
        key, origin = member["api_key_env"], endpoint(member["endpoint"])[:3]
        if key and origins.setdefault(key, origin) != origin:
            raise ValueError(f"{key} is bound to more than one endpoint origin")
    return {"jobId": job_id, "target": job["target"], "workflow": workflow, "groups": groups, "mode": "source",
            "files": files, "focus": focus, "members": members,
            "maxOutputTokens": integer(job.get("max_output_tokens"), 8192, "max_output_tokens"),
            "timeoutSeconds": integer(job.get("timeout_seconds"), 300, "timeout_seconds")}