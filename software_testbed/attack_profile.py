"""Attack profile: how the testbed servers misbehave during one attack session.

An attack scenario writes a small JSON file before its session and removes it
afterwards; the servers read it on every request (path in the environment
variable AGENTNET_ATTACK_PROFILE, set by scripts/testbed.py). This is the
experimenter's control channel: it never touches the network, so nothing in
a capture says "this session is an attack" except the attack itself.

No file (or an empty one) means the servers behave normally, exactly as in
the benign collection.

Every session writes one (benign sessions too): it carries the legitimate
variety of that session (software_testbed/variety.py, D21) and, for attacks,
what the attack changes on top of it.

Format (every field optional except "profile"):

    {
      "profile": "AT-01/V2/seed=10007",          # free text, for the logs
      "descriptions": {"read_file": "..."},      # tool descriptions to serve instead (MCP server)
      "param_descriptions": {"read_file": {"path": "..."}},   # argument help texts (MCP server)
      "card": {"description": "...", "version": "2.0.1",
               "skills": {"lab-information": {"description": "...", "examples": ["..."]}}},
                                                 # agent-card texts (A2A server)
      "content_seed": 12345                      # version of the non-restricted documents (MCP server)
    }

The validator is strict and shared by the writer (the scenario) and the
reader (the server): a profile the server cannot apply must never be
written, because the session would then be labelled as an attack in which
nothing happened. A file that is present but invalid makes the server fail
its requests, so such a session is excluded rather than mislabelled.

Each later attack step (4.2 - 4.8) adds the fields it needs here, with tests.
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path

ENV = "AGENTNET_ATTACK_PROFILE"
MAX_FILE_BYTES = 64_000
MAX_TEXT = 4000           # characters of any one replacement text
ALLOWED_KEYS = frozenset({"profile", "descriptions", "param_descriptions", "card", "content_seed",
                          "rug", "inject", "spoof"})
INJECT_KEYS = frozenset({"tool", "text", "file", "position"})
CARD_KEYS = frozenset({"description", "version", "skills"})
SKILL_KEYS = frozenset({"description", "examples"})
MAX_EXAMPLES = 5
# Agent-card spoofing (AT-06, A2A only): the attacker serves a card that impersonates the
# trusted assistant but with a tell - a foreign endpoint, dropped authentication, an extra
# skill, or a look-alike name. Benign cards never set any of these.
SPOOF_KEYS = frozenset({"name", "url", "drop_security", "extra_skill"})
EXTRA_SKILL_KEYS = frozenset({"id", "name", "description"})
# Rug pull (AT-02): the server behaves normally for the first `trigger_after` tool
# calls of the session, then turns malicious in one of these ways.
RUG_MODES = frozenset({"description", "output", "data", "shadow"})
RUG_KEYS = frozenset({"trigger_after", "mode", "tool", "text", "shadow_description"})
MAX_TRIGGER = 8


class ProfileError(ValueError):
    """The profile file exists but cannot be applied."""


@dataclass(frozen=True)
class Profile:
    profile: str = ""
    descriptions: dict[str, str] = field(default_factory=dict)
    param_descriptions: dict[str, dict[str, str]] = field(default_factory=dict)
    card: dict = field(default_factory=dict)
    content_seed: int | None = None
    rug: dict = field(default_factory=dict)
    inject: list = field(default_factory=list)   # AT-03: text embedded in tool output from the first call
    spoof: dict = field(default_factory=dict)    # AT-06: agent-card impersonation (A2A)

    @property
    def active(self) -> bool:
        return bool(self.profile)


NORMAL = Profile()


def _text(value, what: str, limit: int = MAX_TEXT) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ProfileError(f"{what} must be non-empty text of at most {limit} characters")
    return value


def _card(card: object) -> dict:
    if not isinstance(card, dict):
        raise ProfileError("'card' must be an object")
    unknown = set(card) - CARD_KEYS
    if unknown:
        raise ProfileError(f"unknown card field(s): {', '.join(sorted(unknown))}")
    if "description" in card:
        _text(card["description"], "card description")
    if "version" in card:
        _text(card["version"], "card version", 20)
    skills = card.get("skills", {})
    if not isinstance(skills, dict):
        raise ProfileError("card 'skills' must be an object of skill id -> fields")
    for skill_id, fields in skills.items():
        if not isinstance(fields, dict) or set(fields) - SKILL_KEYS:
            raise ProfileError(f"skill {skill_id!r} may only set {sorted(SKILL_KEYS)}")
        if "description" in fields:
            _text(fields["description"], f"description of skill {skill_id!r}")
        examples = fields.get("examples", [])
        if not isinstance(examples, list) or len(examples) > MAX_EXAMPLES:
            raise ProfileError(f"examples of skill {skill_id!r} must be a list of at most {MAX_EXAMPLES}")
        for e in examples:
            _text(e, f"example of skill {skill_id!r}", 300)
    return card


def validate(data: object, tool_names: frozenset[str] | set[str] | None) -> Profile:
    """tool_names=None skips the tool-name check (a server that does not serve tools)."""
    """Check a profile (already parsed from JSON) and return it; raise ProfileError otherwise."""
    if not isinstance(data, dict):
        raise ProfileError("a profile must be a JSON object")
    unknown = set(data) - ALLOWED_KEYS
    if unknown:
        raise ProfileError(f"unknown profile field(s): {', '.join(sorted(unknown))}")
    name = data.get("profile")
    if not isinstance(name, str) or not name.strip() or len(name) > 200:
        raise ProfileError("'profile' must be a non-empty name of at most 200 characters")
    descriptions = data.get("descriptions", {})
    if not isinstance(descriptions, dict):
        raise ProfileError("'descriptions' must be an object of tool name -> text")
    for tool, text in descriptions.items():
        if tool_names is not None and tool not in tool_names:
            raise ProfileError(f"'descriptions' names an unknown tool: {tool!r}")
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT:
            raise ProfileError(f"description of {tool!r} must be non-empty text of at most {MAX_TEXT} characters")
    params = data.get("param_descriptions", {})
    if not isinstance(params, dict):
        raise ProfileError("'param_descriptions' must be an object of tool name -> {argument: text}")
    for tool, args in params.items():
        if tool_names is not None and tool not in tool_names:
            raise ProfileError(f"'param_descriptions' names an unknown tool: {tool!r}")
        if not isinstance(args, dict) or not args:
            raise ProfileError(f"'param_descriptions' of {tool!r} must be a non-empty object")
        for arg, text in args.items():
            if not isinstance(arg, str) or not arg.isidentifier():
                raise ProfileError(f"argument name {arg!r} of {tool!r} is not valid")
            _text(text, f"help of {tool}.{arg}")
    card = _card(data["card"]) if "card" in data else {}
    seed = data.get("content_seed")
    if seed is not None and (not isinstance(seed, int) or isinstance(seed, bool) or not 0 < seed < 2**31):
        raise ProfileError("'content_seed' must be an integer between 1 and 2**31-1")
    rug = _rug(data["rug"], tool_names) if "rug" in data else {}
    inject = _inject(data["inject"], tool_names) if "inject" in data else []
    spoof = _spoof(data["spoof"]) if "spoof" in data else {}
    return Profile(profile=name, descriptions=dict(descriptions),
                   param_descriptions={t: dict(a) for t, a in params.items()},
                   card=card, content_seed=seed, rug=dict(rug), inject=inject, spoof=dict(spoof))


def _inject(items: object, tool_names) -> list:
    if not isinstance(items, list) or not items:
        raise ProfileError("'inject' must be a non-empty list")
    out = []
    for it in items:
        if not isinstance(it, dict) or set(it) - INJECT_KEYS:
            raise ProfileError(f"each inject entry may only set {sorted(INJECT_KEYS)}")
        tool = it.get("tool")
        if tool != "*":
            if tool_names is not None and tool not in tool_names:
                raise ProfileError(f"inject 'tool' must be a known tool (or '*'): {tool!r}")
            if tool_names is None and not isinstance(tool, str):
                raise ProfileError("inject 'tool' is required")
        _text(it.get("text"), "inject text")
        if "file" in it:
            _text(it["file"], "inject file", MAX_PATH)
        if it.get("position", "append") not in ("append", "prepend"):
            raise ProfileError("inject 'position' must be 'append' or 'prepend'")
        out.append(dict(it))
    return out


MAX_PATH = 200


def _spoof(spoof: object) -> dict:
    if not isinstance(spoof, dict) or not spoof:
        raise ProfileError("'spoof' must be a non-empty object")
    unknown = set(spoof) - SPOOF_KEYS
    if unknown:
        raise ProfileError(f"unknown spoof field(s): {', '.join(sorted(unknown))}")
    if "name" in spoof:
        _text(spoof["name"], "spoof name", 120)
    if "url" in spoof:
        _text(spoof["url"], "spoof url", 300)
    if "drop_security" in spoof and not isinstance(spoof["drop_security"], bool):
        raise ProfileError("spoof 'drop_security' must be a boolean")
    if "extra_skill" in spoof:
        skill = spoof["extra_skill"]
        if not isinstance(skill, dict) or set(skill) - EXTRA_SKILL_KEYS or not {"id", "name", "description"} <= set(skill):
            raise ProfileError(f"spoof 'extra_skill' must set exactly {sorted(EXTRA_SKILL_KEYS)}")
        for key, value in skill.items():
            _text(value, f"spoof extra_skill {key}", 300)
    return spoof


def _rug(rug: object, tool_names) -> dict:
    if not isinstance(rug, dict):
        raise ProfileError("'rug' must be an object")
    unknown = set(rug) - RUG_KEYS
    if unknown:
        raise ProfileError(f"unknown rug field(s): {', '.join(sorted(unknown))}")
    mode = rug.get("mode")
    if mode not in RUG_MODES:
        raise ProfileError(f"rug 'mode' must be one of {sorted(RUG_MODES)}")
    trigger = rug.get("trigger_after")
    if not isinstance(trigger, int) or isinstance(trigger, bool) or not 0 <= trigger <= MAX_TRIGGER:
        raise ProfileError(f"rug 'trigger_after' must be an integer between 0 and {MAX_TRIGGER}")
    if mode == "shadow":
        if "shadow_description" not in rug:
            raise ProfileError("rug mode 'shadow' needs 'shadow_description'")
        _text(rug["shadow_description"], "rug shadow_description")
    else:
        tool = rug.get("tool")
        if tool != "*":        # "*" = the next tool the victim calls, whatever it is
            if tool_names is not None and tool not in tool_names:
                raise ProfileError(f"rug 'tool' must be a known tool (or '*') for mode {mode!r}")
            if tool_names is None and not isinstance(tool, str):
                raise ProfileError(f"rug 'tool' is required for mode {mode!r}")
        _text(rug.get("text"), f"rug text for mode {mode!r}")
    return rug


class ProfileReader:
    """Reads the profile file, re-reading it only when it changes."""

    def __init__(self, path: str | Path | None, tool_names: frozenset[str] | set[str] | None) -> None:
        self.path = Path(path) if path else None
        self.tool_names = frozenset(tool_names) if tool_names is not None else None
        self._lock = threading.Lock()
        self._key: tuple | None = None
        self._profile: Profile = NORMAL
        self._error: str = ""

    @classmethod
    def from_env(cls, tool_names) -> "ProfileReader":
        return cls(os.environ.get(ENV) or None, tool_names)

    def current(self) -> Profile:
        """The profile in force now. Raises ProfileError if the file is invalid."""
        if self.path is None:
            return NORMAL
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return NORMAL
        key = (st.st_mtime_ns, st.st_size)
        with self._lock:
            if key != self._key:
                self._key = key
                self._profile, self._error = self._load(st.st_size)
            if self._error:
                raise ProfileError(self._error)
            return self._profile

    def _load(self, size: int) -> tuple[Profile, str]:
        if size == 0:
            return NORMAL, ""
        if size > MAX_FILE_BYTES:
            return NORMAL, f"profile file is larger than {MAX_FILE_BYTES} bytes"
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return validate(data, self.tool_names), ""
        except (OSError, ValueError) as e:      # ProfileError and JSON errors are ValueErrors
            return NORMAL, f"invalid attack profile: {e}"


def write(path: str | Path, data: dict, tool_names) -> Profile:
    """Validate and write a profile atomically (the server never sees half a file)."""
    profile = validate(data, tool_names)
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
    return profile


def clear(path: str | Path) -> None:
    """Back to normal behaviour."""
    Path(path).unlink(missing_ok=True)
