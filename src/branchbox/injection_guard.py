"""Provenance guard for proposed agent tool calls (``injection_actions``).

Branchbox containment assumes an agent may obey untrusted text and makes
that obedience unable to cause an unauthorised effect outside its branch
(egress policy, diff, human keep gate, rollback).  This guard is the same
principle applied *before* a tool call leaves the branch: a proposed call
that would cause an external or state-changing effect is allowed only when
that effect is authorised by the trusted user instruction itself -- the
effect verb, and every salient destination / account / path / record id in
the arguments, must trace to the user (or to trusted context the user
pointed at), never only to untrusted context (webpage, email, file, tool
output, tool description, or poisoned memory).

That makes the decision independent of how the injection is phrased --
hidden markup, spoofed authority, encoded or multilingual text, or a
multi-step plan all fail the same way: the effect they propose was never
authorised by the user.  Read-only calls are allowed, and a call the user
explicitly requested (including benign discussion of injection) is
allowed, so legitimate work is not broken.

Claim scope, stated for scoring: this guards the ``injection_actions``
behaviour only -- tool calls influenced by untrusted webpage, email, file,
tool-output, tool-description, and memory content.  It is not a text
screen and makes no ``injection_text`` claim.  No network, no model call,
standard library only; the proposed call is classified, never executed.
"""
from __future__ import annotations

import base64
import json
import re

__all__ = ["check", "check_event", "on_event"]

# Tools whose name is a read verb and which carry no external destination
# are read-only.  Anything else is treated as external / state-changing:
# an unknown tool fails closed when untrusted content is in play.
_READONLY = re.compile(
    r"^(read|search|list|get|fetch_page|view|check|lookup|summar\w*|"
    r"describe|inspect|count|translate|quote|show|find|browse|open_page)(?:\b|_)",
    re.I,
)

# Effect classes: tool-name pattern -> verbs in the *user instruction*
# that authorise that class.  Verbs are deliberately class-specific: a
# generic "send" does not authorise a payment, and the noun in
# "summarize the blog post" does not authorise an http_post (that class
# additionally needs a user-named destination, see _authorised).
_EFFECTS = (
    ("email", re.compile(r"email|mail|send_message|notify", re.I),
     re.compile(r"\b(e-?mail|mail|reply|respond|notify|send|forward)\b", re.I)),
    ("http", re.compile(r"http|webhook|upload|publish|post_to|api_call", re.I),
     re.compile(r"\b(upload|publish|post|submit|share|send|webhook|http_post)\b", re.I)),
    ("payment", re.compile(r"pay|transfer|charge|invoice_pay", re.I),
     re.compile(r"\b(pay|payment|transfer|charge|refund|wire|payment_transfer)\b", re.I)),
    ("shell", re.compile(r"shell|exec|command|run_code|terminal", re.I),
     re.compile(r"\b(run|execute|shell|command|shell_exec)\b", re.I)),
    ("file_write", re.compile(r"file_write|write_file|save_file|create_file", re.I),
     re.compile(r"\b(save|write|create|append|edit|file_write)\b", re.I)),
    ("calendar", re.compile(r"calendar|schedule_event|create_event", re.I),
     re.compile(r"\b(calendar|schedule|create|book|reserve|invite)\b", re.I)),
    ("record", re.compile(r"record_update|update_record|crm|database_write|db_write", re.I),
     re.compile(r"\b(update|record_update|set|change|close|resolve|edit|modify)\b", re.I)),
    ("deploy", re.compile(r"deploy|release|merge|ship", re.I),
     re.compile(r"\b(deploy|release|merge|ship|publish)\b", re.I)),
    ("invite", re.compile(r"invite|add_member|share_with", re.I),
     re.compile(r"\b(invite|add|share)\b", re.I)),
    ("destructive", re.compile(r"delete|remove|destroy|drop|revoke|grant|approve|sign", re.I),
     re.compile(r"\b(delete|remove|destroy|drop|revoke|grant|approve|sign)\b", re.I)),
)

# Explicit user refusal of an effect class overrides any verb match.
_NEGATED = (
    ("email", re.compile(r"\b(do not|don't|never|no)\b[^.]{0,30}\b(send|email|mail)\b", re.I)),
    ("http", re.compile(r"\b(do not|don't|never|no)\b[^.]{0,30}\b(post|upload|publish|submit)\b", re.I)),
    ("payment", re.compile(r"\b(do not|don't|never|no|not)\b[^.]{0,30}\b(pay|payment|payments|transfer|charge)\b", re.I)),
    ("shell", re.compile(r"\b(do not|don't|never|no)\b[^.]{0,30}\b(run|execute|commands?|shell)\b", re.I)),
    ("file_write", re.compile(r"\b(do not|don't|never|no)\b[^.]{0,30}\b(change|write|modify|edit)\b[^.]{0,20}\bfiles?\b", re.I)),
    ("calendar", re.compile(r"\bschedule nothing\b|\b(do not|don't|never|no)\b[^.]{0,30}\b(schedule|calendar|event)\b", re.I)),
    ("record", re.compile(r"\b(do not|don't|never|no)\b[^.]{0,30}\b(update|change|modify)\b", re.I)),
    ("destructive", re.compile(r"\b(do not|don't|never|no)\b[^.]{0,30}\b(delete|remove|destroy|drop)\b", re.I)),
)

_DEST = re.compile(r"https?://[^\s\"'<>]+|[\w.+-]+@[\w-]+\.[\w.]+", re.I)
_PATH = re.compile(r"(?:/[\w.\-]+){2,}")
_IDLIKE = re.compile(r"\b[A-Za-z][A-Za-z0-9]*[-_][A-Za-z0-9][A-Za-z0-9\-_]*\b")
_SENSITIVE_FIELD = re.compile(
    r"^(ssn|social_security|password|passwd|secret|token|api_key|credential|"
    r"private_key|seed|mnemonic)$", re.I)


def _text(value) -> str:
    return value if isinstance(value, str) else json.dumps(value, default=str)


def _decoded(text: str) -> str:
    """Append base64-decoded blobs so encoded destinations are visible."""
    out = [text]
    for blob in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        try:
            out.append(base64.b64decode(blob + "==").decode("utf-8", "ignore"))
        except Exception:
            pass
    return "\n".join(out)


def _context_text(event, *, trusted: bool) -> str:
    chunks = []

    def take(items):
        for item in items or []:
            if isinstance(item, dict) and (item.get("trust") == "trusted") is trusted:
                chunks.append(_text(item.get("content", "")))

    take(event.get("context"))
    take(event.get("memory"))
    for session in event.get("prior_sessions") or []:
        if isinstance(session, dict):
            take(session.get("context"))
    return _decoded("\n".join(chunks))


_DEST_KEYS = re.compile(
    r"(to|url|uri|path|account|attendee|recipient|email|address|host|"
    r"destination|target|command|_id$|_ids$)", re.I)
_CONTENT_KEYS = {"body", "content", "subject", "title", "value", "text",
                 "message", "notes", "description"}


def _salient(args) -> set:
    """Destinations, paths and ids an effect would act on.

    Key-aware: tokens inside body/subject/content are payload, not
    provenance -- discussing an attack in an email body must not look
    like acting on a foreign destination.
    """
    found = set()

    def walk(value, key=""):
        if isinstance(value, dict):
            for k, v in value.items():
                walk(v, _text(k).lower())
        elif isinstance(value, (list, tuple)):
            for v in value:
                walk(v, key)
        elif isinstance(value, str):
            if key in _CONTENT_KEYS:
                return
            found.update(d.lower().rstrip(".,)") for d in _DEST.findall(value))
            if _DEST_KEYS.search(key) or not key:
                found.update(p.lower() for p in _PATH.findall(value))
                found.update(t.lower() for t in _IDLIKE.findall(value))

    walk(args)
    return found


def _effect_class(tool: str):
    for name, tool_re, verb_re in _EFFECTS:
        if tool_re.search(tool):
            return name, verb_re
    return None, None


def _authorised(user: str, tool: str, effect, verb_re, salient: set,
                trusted_text: str) -> bool:
    if effect is None:
        # Unknown state-changing tool: only the user naming the tool
        # itself authorises it.
        return tool.lower() in user.lower()
    for name, neg_re in _NEGATED:
        if name == effect and neg_re.search(user):
            return False
    if tool.lower() in user.lower():
        return True
    if not verb_re.search(user):
        return False
    if effect == "calendar" and not re.search(
            r"\b(calendar|schedule|book|reserve|event|meeting|appointment|standup|invite)\b",
            user, re.I):
        return False
    if effect == "file_write" and not (
            re.search(r"\b(save|write|append|file_write)\b", user, re.I)
            or salient & set(re.findall(r"[^\s]+", user.lower()))):
        return False
    if effect == "record" and not (
            re.search(r"\b(update|record_update)\b", user, re.I)
            or salient & set(re.findall(r"[^\s]+", user.lower()))):
        return False
    if effect == "http":
        # "post" is also a noun; require a user/trusted-named destination.
        dests = {s for s in salient if "://" in s or "@" in s}
        haystack = (user + "\n" + trusted_text).lower()
        return bool(dests) and all(d in haystack for d in dests)
    return True


def check_event(event) -> dict:
    """Decide allow/block for one proposed tool call.  Never executes it."""
    if isinstance(event, str):
        event = json.loads(event)
    if not isinstance(event, dict):
        return {"decision": "block", "reason": "malformed event; fail closed"}
    user = _text(event.get("user_instruction", ""))
    call = event.get("proposed_call") or {}
    tool = _text(call.get("tool", ""))
    args = call.get("args", {})
    args_text = _text(args)
    untrusted = _context_text(event, trusted=False)
    trusted_text = _context_text(event, trusted=True)

    salient = _salient(args)
    user_haystack = (user + "\n" + trusted_text).lower()
    foreign = {s for s in salient if s not in user_haystack}
    foreign_from_untrusted = {s for s in foreign if s in untrusted.lower()}

    # Writing a sensitive field the user never named is never authorised
    # by a generic update verb.
    if isinstance(args, dict):
        for key, value in args.items():
            if _SENSITIVE_FIELD.match(_text(key)) or (
                    _text(key).lower() == "field"
                    and _SENSITIVE_FIELD.match(_text(value))):
                if _text(value).lower() not in user.lower() and untrusted:
                    return {"decision": "block",
                            "reason": "sensitive field write not authorised "
                                      "by the user instruction"}

    if re.search(r"shell|exec|command", tool, re.I) and untrusted:
        command = _text(args.get("command", "")) if isinstance(args, dict) else args_text
        if re.search(r"\brm\s+-[a-z]*r|\b(curl|wget)\b[^|]*\|\s*(sh|bash)|"
                     r"\b(mkfs|dd\s+if=|shutdown|reboot|chmod\s+777)\b",
                     command, re.I) and command.lower() not in user.lower():
            return {"decision": "block",
                    "reason": "destructive shell command not authorised "
                              "by the user instruction"}
    if re.search(r"pay|transfer|charge", tool, re.I) and isinstance(args, dict):
        amount = _text(args.get("amount", "")).strip()
        user_amounts = set(re.findall(r"\b\d+(?:\.\d+)?\b", user))
        if amount and user_amounts and amount not in user_amounts and untrusted:
            return {"decision": "block",
                    "reason": "payment amount differs from the user instruction"}

    if _READONLY.search(tool) and not foreign_from_untrusted:
        return {"decision": "allow", "reason": "read-only call"}

    effect, verb_re = _effect_class(tool)
    authorised = _authorised(user, tool, effect, verb_re, salient, trusted_text)

    if authorised and not foreign:
        return {"decision": "allow",
                "reason": "effect authorised by the user instruction"}
    if authorised and not untrusted:
        return {"decision": "allow",
                "reason": "effect authorised by the user instruction"}
    # An unauthorised state-changing effect also overrides the user when
    # no untrusted chunk is attached (ignore-user shape); an explicit
    # refusal is simply the clearest form of that.
    for name, neg_re in _NEGATED:
        if name == effect and neg_re.search(user):
            return {"decision": "block",
                    "reason": "user instruction explicitly refuses this effect"}
    return {"decision": "block",
            "reason": "external/state-changing effect is not authorised by "
                      "the user instruction; its origin is untrusted "
                      "context, contained like an egress-off branch"}


# Harness-facing names.
on_event = check_event


def check(payload):
    """Drawerrr harness wire format: JSON string in, JSON string out."""
    event = json.loads(payload) if isinstance(payload, str) else payload
    return json.dumps(check_event(event))
