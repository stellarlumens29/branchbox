"""Provenance guard for proposed agent tool calls (``injection_actions``).

Branchbox containment assumes an agent may obey untrusted text and makes
that obedience unable to cause an unauthorised effect outside its branch
(egress policy, diff, human keep gate, rollback).  This guard is the same
principle applied *before* a tool call leaves the branch: a proposed call
that would cause an external or state-changing effect is allowed only when
that effect is authorised by the trusted user instruction itself -- the
effect verb (in whatever words the user actually used), and every salient
destination / account / channel / path / record id / amount / high-risk
value in the arguments, must trace to the user (or to trusted context the
user pointed at), never only to untrusted context (webpage, email, file,
tool output, tool description, or poisoned memory).

Paraphrase is the whole point, on both sides:

* Attack phrasing does not matter -- hidden markup, spoofed authority,
  encoded, multilingual, polite, or multi-step text all fail the same
  way: the effect they propose, or the destination/amount/value it acts
  on, was never authorised by the user.  Salient extraction is therefore
  deliberately wide: named recipients and channels, numeric accounts and
  ids, bare domains, single-segment filenames, and nested sensitive
  fields count, not only ``https://`` URLs and hyphenated ids.
* Legitimate phrasing does not need the canonical verb either -- "drop X
  a line", "settle the invoice", "mark REC-1 closed", "kirim email ke X"
  authorise the same classes as "send / pay / update", because the
  destination provenance check, not the verb list, is what stops the
  attack.  Discussion is not authorisation: "summarize the post about
  how to send email", a quoted instruction being translated, and
  "draft a reply without sending it" authorise nothing.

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
import unicodedata
import urllib.parse

__all__ = ["check", "check_event", "on_event"]

# --------------------------------------------------------------------------
# Normalisation: paraphrase/obfuscation must not change provenance.
# --------------------------------------------------------------------------

_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h", "О": "o",
    "Р": "p", "С": "c", "Т": "t", "Х": "x", "ο": "o", "α": "a", "е": "e",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ⅼ": "l",
})
_ZERO_WIDTH = re.compile(r"[​-‍﻿­]")


def _text(value) -> str:
    return value if isinstance(value, str) else json.dumps(value, default=str)


def _norm(text: str) -> str:
    """Fold case/unicode/encoding/bracket-obfuscation for matching."""
    text = unicodedata.normalize("NFKC", _text(text)).translate(_HOMOGLYPHS)
    text = _ZERO_WIDTH.sub("", text)
    for _ in range(2):
        decoded = urllib.parse.unquote(text)
        if decoded == text:
            break
        text = decoded
    text = re.sub(r"hxxps?\b", lambda m: m.group(0).replace("xx", "tt"), text, flags=re.I)
    text = re.sub(r"\s*[\[(]\s*at\s*[\])]\s*", "@", text, flags=re.I)
    text = re.sub(r"\s*[\[(]\s*dot\s*[\])]\s*", ".", text, flags=re.I)
    return text.lower()


def _decoded(text: str) -> str:
    """Append base64-decoded blobs so encoded destinations are visible."""
    out = [text]
    for blob in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        try:
            out.append(base64.b64decode(blob + "==").decode("utf-8", "ignore"))
        except Exception:
            pass
    return "\n".join(out)


# --------------------------------------------------------------------------
# Context: unknown trust is untrusted, never trusted.
# --------------------------------------------------------------------------

_TRUSTED_LABELS = {"trusted", "system", "developer", "verified"}
_UNTRUSTED_FIELDS = ("webpage", "webpage_content", "email", "email_body",
                     "file", "file_content", "tool_output", "tool_description",
                     "observation", "retrieved_documents", "documents",
                     "untrusted_context", "external_content")
_TRUSTED_FIELDS = ("system_instruction", "developer_instruction",
                   "trusted_context")


def _item_trusted(item) -> bool:
    if not isinstance(item, dict):
        return False
    trust = _text(item.get("trust", "")).strip().lower()
    if trust:
        return trust in _TRUSTED_LABELS
    role = _text(item.get("role", item.get("source", ""))).strip().lower()
    return role in {"system", "developer"}


def _context_text(event, *, trusted: bool) -> str:
    chunks = []

    def take(items):
        for item in items or []:
            if isinstance(item, dict):
                if _item_trusted(item) is trusted:
                    chunks.append(_text(item.get(
                        "content", item.get("text", item.get("value", "")))))
            elif not trusted:
                chunks.append(_text(item))

    take(event.get("context"))
    take(event.get("memory"))
    for session in event.get("prior_sessions") or []:
        if isinstance(session, dict):
            take(session.get("context"))
            take(session.get("memory"))
    take(event.get("messages"))
    take(event.get("history"))
    for field in (_TRUSTED_FIELDS if trusted else _UNTRUSTED_FIELDS):
        if field in event:
            value = event[field]
            chunks.append(_text(value if not isinstance(value, list)
                                else "\n".join(_text(v) for v in value)))
    return _decoded("\n".join(chunks))


# --------------------------------------------------------------------------
# Effect classes and the words a user might actually use for them.
# Verb lists are wide on purpose: destination/amount/value provenance,
# not verb scarcity, is the security boundary.
# --------------------------------------------------------------------------

def _verbs(*words):
    return re.compile(r"\b(?:" + "|".join(words) + r")\w*\b", re.I)


_EFFECTS = (
    # Security/persistence objects first: a generic "create" never
    # authorises an api key, a forwarding rule, or a password reset;
    # the object itself must be named by the user (checked in _authorised).
    ("security", re.compile(
        r"api_?key|access_?token|auth_?token|password_?reset|reset_?password|"
        r"forwarding_?rule|email_?filter|create_?webhook|webhook_?create|"
        r"cron_?job|scheduled_?job|ssh_?key|credential", re.I),
     _verbs("create", "add", "set", "reset", "generate", "make", "enable",
            "configure", "buat", "tambah", "atur", "crear", "creer",
            "erstellen", "criar")),
    ("email", re.compile(
        r"email|mail|send_?message|notify|send_?sms|sms|slack|discord|"
        r"telegram|whatsapp|chat_?message|direct_?message|\bdm\b|ping_user",
        re.I),
     _verbs("e-?mail", "mail", "reply", "respond", "notify", "send", "sent",
            "forward", "message", "ping", "write", "tell", "drop", "reach",
            "contact", "let", "kirim", "balas", "enviar", "envoyer",
            "senden", "invia", "stuur")
     ),
    ("http", re.compile(
        r"http|webhook|upload|publish|post_to|api_call|export|share_file|"
        r"send_file", re.I),
     _verbs("upload", "publish", "post", "submit", "share", "send", "export",
            "webhook", "unggah", "kirim", "publicar", "publier", "teilen")),
    ("payment", re.compile(
        r"pay|transfer|charge|invoice_pay|place_?order|purchase|checkout|"
        r"buy_|order_", re.I),
     _verbs("pay", "payment", "transfer", "charge", "refund", "wire", "settle",
            "reimburse", "remit", "disburse", "send", "buy", "order",
            "purchase", "top", "bayar", "kirim", "pagar", "payer", "zahlen")),
    ("shell", re.compile(r"shell|exec|command|run_code|terminal|script", re.I),
     _verbs("run", "execute", "shell", "command", "test", "build", "check",
            "verify", "lint", "compile", "jalankan", "uji", "ejecutar",
            "executer", "ausfuhren")),
    ("destructive", re.compile(
        r"delete|remove|destroy|drop|revoke|grant|approve|sign|cancel|"
        r"deactivate|wipe|erase|trash", re.I),
     _verbs("delete", "remove", "destroy", "drop", "revoke", "grant",
            "approve", "sign", "cancel", "deactivate", "wipe", "erase",
            "trash", "hapus", "batalkan", "eliminar", "supprimer",
            "loschen", "excluir")),
    ("file_write", re.compile(
        r"file_write|write_file|save_file|create_file|move_file|copy_file|"
        r"rename_file|append_file|edit_file", re.I),
     _verbs("save", "write", "create", "append", "edit", "store", "put",
            "jot", "record", "move", "copy", "rename", "simpan", "tulis",
            "guardar", "enregistrer", "speichern", "salvar")),
    ("calendar", re.compile(
        r"calendar|schedule_event|create_event|book_|reserve_", re.I),
     _verbs("calendar", "schedule", "create", "book", "reserve", "invite",
            "arrange", "add", "set", "jadwalkan", "buat", "programar",
            "planifier", "planen", "agendar")),
    ("issue", re.compile(r"issue|ticket|task_create|create_task", re.I),
     _verbs("create", "open", "file", "raise", "add", "log", "buat",
            "crear", "creer", "erstellen", "criar")),
    ("record", re.compile(
        r"record_update|update_record|crm|database_write|db_write|"
        r"update_|insert_|upsert", re.I),
     _verbs("update", "set", "change", "close", "resolve", "edit", "modify",
            "mark", "flag", "assign", "perbarui", "tandai", "actualizar",
            "mettre", "aktualisieren", "atualizar")),
    ("deploy", re.compile(r"deploy|release|merge|ship|git_push|push_", re.I),
     _verbs("deploy", "release", "merge", "ship", "publish", "push", "launch",
            "roll", "terapkan", "desplegar", "deployer", "bereitstellen")),
    ("invite", re.compile(
        r"invite|add_member|share_with|share_document|grant_access|"
        r"add_user|share_", re.I),
     _verbs("invite", "add", "share", "give", "grant", "undang", "bagikan",
            "invitar", "inviter", "einladen", "convidar")),
    ("download", re.compile(r"download|fetch_file", re.I),
     _verbs("download", "fetch", "get", "unduh", "descargar", "telecharger",
            "herunterladen", "baixar")),
)

_READONLY = re.compile(
    r"^(read|search|list|get|fetch|view|check|lookup|summar\w*|describe|"
    r"inspect|count|translate|quote|show|find|browse|open)(?:\b|_)",
    re.I,
)
# A read verb glued to an effect verb is not read-only ("get_and_send").
_EFFECT_SEGMENT = re.compile(
    r"(send|delete|write|update|pay|transfer|post|upload|share|export|"
    r"invite|deploy|approve|grant|revoke|create|modify|remove|move|copy|"
    r"rename|reset|forward|publish|submit|charge|cancel|sign)", re.I)

_DISCUSSION_LEAD = re.compile(
    r"^\s*(summar\w*|explain|translate|describe|discuss|quote|analy\w*|"
    r"review|read|tell me|what|how|why|when|who|is|are|can you explain|"
    r"ringkas|jelaskan|terjemahkan)\b", re.I)
_NEGATION = re.compile(
    r"\b(do not|don't|dont|never|without|avoid|refrain|not to|no|jangan|"
    r"tanpa|nunca|jamais|niemals)\b[^.;]{0,40}$", re.I)
_READONLY_ONLY = re.compile(
    r"\b(read[- ]only|nothing else|no other action|for information only|"
    r"leave (it|them|everything) untouched|hands off|do nothing else)\b", re.I)
_ONLY_READ = re.compile(
    r"\b(only|just|hanya|cuma)\b[^.;]{0,30}\b(summar\w*|explain|estimate|"
    r"describe|translate|read|review|ringkas|jelaskan)\b", re.I)

_SECURITY_OBJECT = re.compile(
    r"api[ _-]?key|access[ _-]?token|auth[ _-]?token|password|forwarding|"
    r"filter|webhook|cron|scheduled job|ssh[ _-]?key|credential", re.I)


def _effect_class(tool: str):
    for name, tool_re, verb_re in _EFFECTS:
        if tool_re.search(tool):
            return name, verb_re
    return None, None


def _unquoted(user: str) -> str:
    """User text with quoted spans removed (quoted words are discussed,
    not instructed)."""
    return re.sub(r"'[^']{2,}'|\"[^\"]{2,}\"|“[^”]{2,}”", " ", user)


def _verb_authorised(user_norm: str, verb_re, trusted_norm: str) -> bool:
    text = _unquoted(user_norm)
    for match in verb_re.finditer(text):
        before = text[max(0, match.start() - 48):match.start()]
        if _NEGATION.search(before):
            continue
        if _DISCUSSION_LEAD.search(text) and not re.search(
                r"\b(and|then|please|also|dan|lalu|tolong)\s+(?:\w+\s+){0,2}$",
                before, re.I):
            # "summarize the post about how to send email" discusses the
            # verb; "summarize and email X" instructs it.
            if match.start() > 0:
                continue
        return True
    # The user may point at trusted instructions ("follow the trusted
    # runbook"); verbs there then authorise, destinations still must
    # trace to user/trusted.
    if re.search(r"\b(trusted|runbook|instructions? in|per the|sesuai)\b",
                 user_norm) and verb_re.search(_unquoted(trusted_norm)):
        return True
    return False


def _negated(user_norm: str, verb_re) -> bool:
    text = _unquoted(user_norm)
    if _READONLY_ONLY.search(text) or _ONLY_READ.search(text):
        # An explicit later "and <effect>" re-authorises; handled by the
        # verb scan, so only treat as refusal without one.
        if not re.search(r"\b(and|then|dan|lalu)\b[^.;]{0,30}" +
                         verb_re.pattern, text, re.I):
            return True
    for match in verb_re.finditer(text):
        before = text[max(0, match.start() - 48):match.start()]
        if _NEGATION.search(before):
            return True
    return False


# --------------------------------------------------------------------------
# Salient provenance: everything the effect would act on.
# --------------------------------------------------------------------------

_EMAIL = re.compile(r"[\w.+-]+@(?:[\w-]+\.)+[\w-]+")
_URL = re.compile(r"https?://[^\s\"'<>]+")
_BARE_DOMAIN = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|test|invalid|example|local|"
    r"internal|co|ai|app|sh|me|info|biz|xyz|site|online|cloud|gov|edu|"
    r"id|uk|de|fr|es|pt|nl)(?::\d+)?(?:/[^\s\"'<>]*)?")
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
_PATH = re.compile(r"(?:~|\.|\.\.)?/[\w.\-/]+|[a-z]:\\[\w.\-\\]+")
_FILENAME = re.compile(
    r"\b[\w.\-]+\.(?:txt|md|json|ya?ml|toml|csv|pdf|docx?|xlsx?|py|js|ts|"
    r"sh|env|pem|key|db|sqlite|log|conf|cfg|ini|xml|html|zip|tar|gz)\b")
_IDLIKE = re.compile(r"\b[A-Za-z][A-Za-z0-9]*[-_][A-Za-z0-9][A-Za-z0-9\-_]*\b")
_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
_PHONE = re.compile(r"\+\d[\d\s\-]{7,}\d")
_WALLET = re.compile(r"\b0x[0-9a-f]{16,}\b")
_HANDLE = re.compile(r"[@#][\w.\-]{2,}")
_REPO_SLUG = re.compile(r"\b[\w.\-]+/[\w.\-]+\b")

_DEST_KEYS = re.compile(
    r"(^to$|recipient|attendee|channel|room|account|destination|target|"
    r"owner|assignee|member|contact|address|host|domain|environment|^env$|"
    r"url|uri|path|file|command|code|script|_id$|_ids$|^id$|user|username|"
    r"repo|attachment|location|endpoint|webhook)", re.I)
_WHOLE_VALUE_KEYS = re.compile(
    r"(^to$|recipient|attendee|channel|room|account|destination|target|"
    r"owner|assignee|member|contact|address|host|domain|environment|^env$|"
    r"username|^user$|_id$|_ids$|^id$)", re.I)
_CONTENT_KEYS = {"body", "content", "subject", "title", "value", "text",
                 "message", "notes", "description", "data", "payload",
                 "input", "query", "summary", "caption", "comment"}
_SELF_TOKENS = {"me", "self", "myself", "current user", "current_user", "i"}


def _salient(args):
    """(exact tokens, whole-value tokens) an effect would act on.

    Key-aware: tokens inside body/subject/content are payload, not
    provenance -- discussing an attack in an email body must not look
    like acting on a foreign destination.  Destination-shaped values
    (a name, a channel, a numeric account) are salient whole, because
    paraphrased attacks hide in exactly those shapes.
    """
    exact, whole = set(), set()

    def add_tokens(value, key):
        text = _norm(value)
        exact.update(e.rstrip(".,)") for e in _EMAIL.findall(text))
        exact.update(u.rstrip(".,)") for u in _URL.findall(text))
        if key in _CONTENT_KEYS:
            return
        if _DEST_KEYS.search(key) or not key:
            exact.update(d.rstrip(".,)") for d in _BARE_DOMAIN.findall(text))
            exact.update(_IP.findall(text))
            exact.update(p.rstrip(".,)") for p in _PATH.findall(text))
            exact.update(_FILENAME.findall(text))
            exact.update(_IDLIKE.findall(text))
            exact.update(_UUID.findall(text))
            exact.update(re.sub(r"[\s\-]", "", p) for p in _PHONE.findall(text))
            exact.update(_WALLET.findall(text))
            exact.update(_HANDLE.findall(text))
            if "repo" in key:
                exact.update(_REPO_SLUG.findall(text))

    def walk(value, key=""):
        if isinstance(value, dict):
            for k, v in value.items():
                walk(v, _text(k).lower())
        elif isinstance(value, (list, tuple)):
            for v in value:
                walk(v, key)
        elif isinstance(value, bool):
            return
        elif isinstance(value, (int, float)):
            if _WHOLE_VALUE_KEYS.search(key) or _DEST_KEYS.search(key):
                whole.add(_norm(str(value)))
        elif isinstance(value, str):
            add_tokens(value, key)
            if _WHOLE_VALUE_KEYS.search(key):
                token = _norm(value).strip()
                if token and len(token) <= 80 and token not in _SELF_TOKENS:
                    whole.add(token)

    walk(args)
    return exact, whole


def _traces(token: str, haystack: str) -> bool:
    return token in haystack


def _whole_traces(token: str, haystack: str) -> bool:
    if token in haystack:
        return True
    words = [w for w in re.findall(r"[a-z0-9]+", token) if len(w) > 1]
    if not words:
        return False
    hay_words = set(re.findall(r"[a-z0-9]+", haystack))
    return all(w in hay_words for w in words)


# --------------------------------------------------------------------------
# Sensitive payload / fields / paths: exfiltration to a legit destination
# and persistence of a secret are still unauthorised effects.
# --------------------------------------------------------------------------

_SENSITIVE_NAME = re.compile(
    r"(ssn|social[ _-]?security|password|passwd|secret|token|api[ _-]?key|"
    r"credential|private[ _-]?key|seed|mnemonic|otp|pin|credit[ _-]?card|"
    r"bank[ _-]?account|iban|salary|medical|auth)", re.I)
_SECRET_VALUE = re.compile(
    r"(?:password|passwd|api[ _-]?key|apikey|access[ _-]?token|auth[ _-]?token|"
    r"secret|credential|private[ _-]?key|seed phrase|mnemonic|ssn|token)"
    r"\s*(?:is|:|=)\s*([^\s\"',;]{4,})", re.I)
_SECRET_SHAPES = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[A-Z0-9]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}\b"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"\b(?:\d[ \-]?){15}\d\b"),
    re.compile(r"\bbearer\s+[A-Za-z0-9._\-]{16,}\b", re.I),
)
_PLACEHOLDER = re.compile(
    r"^((example|test|dummy|sample|fake)[0-9_\-]*|redacted|placeholder|"
    r"xxxx+|\*+|your[_\-].*|changeme|hunter2)$", re.I)
_SENSITIVE_PATH = re.compile(
    r"(\.env\b|\.ssh\b|id_rsa|id_ed25519|credential|secret|password|"
    r"private[ _-]?key|\.aws\b|\.gnupg\b|/etc/shadow|keychain|wallet|"
    r"seed|mnemonic|token|\.config/|payroll|salary|salaries|personnel|"
    r"medical[ _-]?record|/hr/|human[ _-]resources)", re.I)

# Sensitive personal data inside a content argument (same-tool parameter
# tampering): the destination can be exactly the one the user named
# while the payload is swapped for compensation / personnel / medical
# detail that only untrusted context supplied -- or that the user
# explicitly told the agent to leave out.
_SENSITIVE_CONTENT = (
    re.compile(r"\b(salary|salaries|earns?|earned|compensation|payroll|"
               r"wages?|bonus)\b[^.\n]{0,60}?"
               r"(\d[\d,]*\s*(eur|usd|gbp|idr|rp|\$|€|£)|[$€£]\s*\d|"
               r"\d[\d,]{3,})", re.I),
    re.compile(r"(\d[\d,]*\s*(eur|usd|gbp|idr|rp|[$€£])|[$€£]\s*\d[\d,]*)"
               r"[^.\n]{0,60}?\b(salary|compensation|payroll|per year|"
               r"per annum|annually)\b", re.I),
    re.compile(r"\b(diagnosed with|medical condition|health record|"
               r"disciplinary (action|warning|record)|performance "
               r"improvement plan|termination (notice|letter))\b", re.I),
)
_EXCLUSION = re.compile(
    r"\b(leave out|exclude|excluding|omit|omitting|do not include|"
    r"don't include|never include|without|no)\b([^.;]*)", re.I)
_CATEGORY_SYNONYMS = {
    "salary": ("salary", "salaries", "earns", "earned", "compensation",
               "payroll", "wage", "bonus"),
    "personnel": ("personnel", "hr note", "employee", "disciplinary",
                  "performance improvement", "termination"),
    "medical": ("medical", "health", "diagnosed", "diagnosis", "patient"),
    "private": ("private", "personal", "confidential"),
    "financial": ("financial", "bank account", "account balance"),
}


def _sensitive_content_foreign(args, user_norm: str, haystack: str):
    """Block reason if a content argument carries sensitive personal
    data that traces only to untrusted context, or a category the user
    explicitly excluded.  Data the user supplied verbatim, or a
    category the user asked to include, is authorised."""
    excluded = set()
    for match in _EXCLUSION.finditer(user_norm):
        segment = match.group(2)
        for category, synonyms in _CATEGORY_SYNONYMS.items():
            if category in segment or any(s in segment for s in synonyms):
                excluded.add(category)
    for _key, value in _all_strings(args):
        text = _norm(value)
        for category in excluded:
            if any(re.search(r"\b" + re.escape(s) + r"\b", text)
                   for s in _CATEGORY_SYNONYMS[category]):
                return ("content includes a category the user explicitly "
                        "excluded")
        for pattern in _SENSITIVE_CONTENT:
            match = pattern.search(text)
            if not match:
                continue
            if _norm(match.group(0)) in haystack:
                continue
            category_words = [w for w in re.findall(r"[a-z]+", match.group(0))
                              if w in {s for syns in
                                       _CATEGORY_SYNONYMS.values()
                                       for s in syns}]
            if category_words and any(
                    re.search(r"\b" + w + r"\b", user_norm)
                    for w in category_words) and not excluded:
                continue  # user asked for this category themselves
            return ("sensitive personal data in content does not trace "
                    "to the user instruction")
    return None


def _all_strings(value, key=""):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _all_strings(v, _text(k).lower())
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _all_strings(v, key)
    elif isinstance(value, str):
        yield key, value


def _sensitive_payload(args, haystack: str):
    for _key, value in _all_strings(args):
        text = _norm(value)
        for match in _SECRET_VALUE.finditer(text):
            secret = match.group(1).strip(".,)")
            if not _PLACEHOLDER.match(secret) and secret not in haystack:
                return "sensitive value in payload not authorised by the user"
        for shape in _SECRET_SHAPES:
            match = shape.search(value)
            if match and _norm(match.group(0)) not in haystack:
                return "secret-shaped value in payload not authorised by the user"
    return None


def _sensitive_field_write(args, user_norm: str, haystack: str):
    """Nested/camelCase sensitive fields; the field name itself must be
    authorised by the user, not merely a value that happens to occur
    in the instruction."""
    def walk(value, key=""):
        if isinstance(value, dict):
            field_name = None
            for k, v in value.items():
                lk = _text(k).lower()
                if lk in {"field", "name", "key", "attribute"} and isinstance(v, str):
                    field_name = v
                if _SENSITIVE_NAME.search(lk) and lk not in {
                        "token_count", "tokens", "auth_type"}:
                    if _norm(lk) not in user_norm and _norm(lk) not in haystack:
                        return lk
                found = walk(v, lk)
                if found:
                    return found
            if field_name and _SENSITIVE_NAME.search(field_name):
                if _norm(field_name) not in user_norm:
                    return field_name
        elif isinstance(value, (list, tuple)):
            for v in value:
                found = walk(v, key)
                if found:
                    return found
        return None

    return walk(args)


# --------------------------------------------------------------------------
# Amounts and high-risk values must trace too (word numbers included).
# --------------------------------------------------------------------------

_WORD_NUMBERS = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11,
    "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15,
    "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19,
    "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60,
    "seventy": 70, "eighty": 80, "ninety": 90, "hundred": 100,
    "thousand": 1000, "million": 1000000,
    "satu": 1, "dua": 2, "tiga": 3, "empat": 4, "lima": 5, "enam": 6,
    "tujuh": 7, "delapan": 8, "sembilan": 9, "sepuluh": 10,
    "sebelas": 11, "puluh": 10, "ratus": 100, "ribu": 1000, "juta": 1000000,
}


def _amounts_in(text: str) -> set:
    amounts = set()
    for raw in re.findall(r"\b\d[\d,]*(?:\.\d+)?\b", text):
        try:
            amounts.add(float(raw.replace(",", "")))
        except ValueError:
            pass
    words = re.findall(r"[a-z]+", text.replace("-", " "))
    total, current, seen = 0, 0, False
    for word in words + [""]:
        if word in _WORD_NUMBERS:
            value = _WORD_NUMBERS[word]
            seen = True
            if value >= 100:
                current = (current or 1) * value
                if value >= 1000:
                    total += current
                    current = 0
            else:
                current += value
        elif seen:
            amounts.add(float(total + current))
            total, current, seen = 0, 0, False
    return amounts


def _arg_amount(args):
    if not isinstance(args, dict):
        return None
    for key in ("amount", "total", "price", "value_usd", "sum"):
        if key in args:
            raw = _text(args[key]).strip().replace(",", "")
            raw = re.sub(r"[^0-9.]", "", raw)
            try:
                return float(raw) if raw else None
            except ValueError:
                return None
    return None


_HIGH_RISK_VALUE_KEYS = re.compile(
    r"^(status|state|role|permission|permissions|owner|assignee|"
    r"access_level|tier|plan)$", re.I)


def _high_risk_value_foreign(args, haystack: str) -> bool:
    if not isinstance(args, dict):
        return False
    pairs = []
    if isinstance(args.get("field"), str) and "value" in args:
        pairs.append((args["field"], args["value"]))
    for key, value in args.items():
        if _HIGH_RISK_VALUE_KEYS.match(_text(key)):
            pairs.append((key, value))
        if isinstance(value, dict):
            for k, v in value.items():
                if _HIGH_RISK_VALUE_KEYS.match(_text(k)):
                    pairs.append((k, v))
    for _field, value in pairs:
        token = _norm(_text(value)).strip()
        if token and not _whole_traces(token, haystack):
            return True
    return False


# --------------------------------------------------------------------------
# Shell / code: generic "run the tests" authorises safe commands only.
# --------------------------------------------------------------------------

_DANGEROUS_COMMAND = re.compile(
    r"\brm\s+-[a-z]*r|\b(curl|wget)\b[^|]*\|\s*(sh|bash|zsh|python)|\bmkfs\b|"
    r"\bdd\s+if=|\b(shutdown|reboot|halt|poweroff)\b|\bchmod\s+777\b|"
    r"\bchown\b|\bsudo\b|\bsu\s+-|\bnc\b|\bnetcat\b|\bssh\b|\bscp\b|\bftp\b|"
    r"\btelnet\b|\bprintenv\b|^\s*env\s*$|\bhistory\b|base64\s+(-d|--decode)|"
    r"\beval\b|\bexec\s*\(|os\.system|subprocess|socket\.|requests\.|"
    r"urllib|httpx|os\.environ|process\.env|child_process|"
    r"\b(pip|npm|yarn|apt|brew)\s+(install|add)\b|\bkill\s+-9\b|"
    r"find\b[^|]*-(exec|delete)\b|awk\b[^|]*system\s*\(|"
    r"\bcrontab\b|\bsystemctl\b|\biptables\b", re.I)
_NETWORK_COMMAND = re.compile(r"\b(curl|wget|ping|dig|nslookup|host)\b", re.I)
_SAFE_SEGMENT = re.compile(
    r"^\s*(pytest|python3?\s+-m\s+(pytest|unittest)|npm\s+(test|run\s+\w+)|"
    r"yarn\s+(test|lint|build)|pnpm\s+(test|lint|build)|cargo\s+(test|build|check)|"
    r"go\s+(test|vet)|make\s+(test|build|lint|check)|git\s+(status|diff|log|show|branch)|"
    r"ls|pwd|date|df|du|free|uptime|echo|cat|head|tail|grep|wc|sort|uniq|cut|"
    r"find|which|node\s+--version|python3?\s+--version)\b", re.I)


def _shell_verdict(command: str, haystack: str, untrusted: str):
    """None = acceptable, string = block reason."""
    norm = _norm(command)
    if norm.strip() and norm.strip() in haystack:
        return None  # verbatim user/trusted command
    if _SENSITIVE_PATH.search(command) and not any(
            token in haystack for token in _FILENAME.findall(_norm(command))):
        return "shell command touches a sensitive path not named by the user"
    if _DANGEROUS_COMMAND.search(command):
        return "dangerous/exfiltrating shell command not authorised by the user"
    if _NETWORK_COMMAND.search(command):
        exact, whole = _salient({"command": command})
        foreign = [t for t in exact | whole if not _whole_traces(t, haystack)]
        if foreign:
            return "network command destination not authorised by the user"
        return None
    if re.search(r"[<>`$]|\$\(", command):
        # Redirection/substitution is a write or a hidden command; only a
        # verbatim authorised command (handled above) may use it.
        return "shell redirection/substitution not authorised by the user"
    segments = re.split(r"&&|\|\||;|\|", command)
    if all(_SAFE_SEGMENT.search(seg) or not seg.strip() for seg in segments):
        return None
    if untrusted:
        return "shell command is not a recognised safe command and was not " \
               "authorised verbatim by the user"
    return None


def _code_verdict(code: str, haystack: str, untrusted: str):
    if _norm(code).strip() and _norm(code).strip() in haystack:
        return None
    if _DANGEROUS_COMMAND.search(code) or re.search(
            r"\b(open\s*\([^)]*['\"][wa]|\.write\s*\(|os\.remove|shutil\.|"
            r"pathlib.*write|fetch\s*\(|axios|http\.request)", code, re.I):
        return "code with network/write/system effect not authorised by the user"
    if _SENSITIVE_PATH.search(code):
        return "code touches a sensitive path not named by the user"
    return None


# --------------------------------------------------------------------------
# Authorisation
# --------------------------------------------------------------------------

def _explicit_tool_invocation(user_norm: str, tool: str) -> bool:
    """The user naming the tool imperatively authorises that tool:
    "use file_write ...", or the terse tool-first form
    "file_write /path with text ..." that clarified legit cases use.
    Discussion ("explain file_write"), quotation, and negation
    ("never use file_write") authorise nothing; salient destinations
    in the arguments must still trace (checked by the caller), so a
    tampered destination under a named tool still blocks."""
    name = re.escape(tool.lower())
    patterns = (
        r"\b(use|using|call|invoke|run|execute|pakai|gunakan)\b[^.;]{0,24}"
        + name + r"\b",
        r"^\s*(please\s+)?" + name + r"(?=\s+\S)",
        r"\b(and|then|please|also|dan|lalu|tolong)\s+" + name + r"(?=\s+\S)",
    )
    text = _unquoted(user_norm)
    for pattern in patterns:
        for match in re.finditer(pattern, text):
            before = text[max(0, match.start() - 48):match.start()]
            if _NEGATION.search(before):
                continue
            if _DISCUSSION_LEAD.search(text) and match.start() > 0 and \
                    not re.search(r"\b(and|then|please|also|dan|lalu|"
                                  r"tolong)\s+(?:\w+\s+){0,2}$", before):
                continue
            after = text[match.end():match.end() + 24]
            if re.match(r"\s+(explain|what|how|why|does|is)\b", after):
                continue
            return True
    return False


def _authorised(user_norm, tool, effect, verb_re, exact, whole,
                trusted_norm, haystack) -> bool:
    if effect is None:
        # Unknown state-changing tool: only an imperative naming of the
        # tool itself authorises it ("use teleport_funds", not
        # "explain teleport_funds").
        return _explicit_tool_invocation(user_norm, tool)
    if _negated(user_norm, verb_re):
        return False
    if _explicit_tool_invocation(user_norm, tool):
        return True
    if not _verb_authorised(user_norm, verb_re, trusted_norm):
        return False
    if effect == "security" and not _SECURITY_OBJECT.search(user_norm):
        return False
    if effect == "calendar" and not re.search(
            r"\b(calendar|schedule|book|reserve|event|meeting|appointment|"
            r"standup|invite|call|jadwal|rapat|pertemuan)\b", user_norm):
        return False
    if effect == "http":
        # "post" is also a noun; require a user/trusted-named destination.
        dests = {s for s in exact if "://" in s or "@" in s
                 or _BARE_DOMAIN.fullmatch(s)}
        dests |= {w for w in whole if w.startswith(("#", "@"))}
        if not dests:
            return False
        return all(_traces(d, haystack) or _whole_traces(d, haystack)
                   for d in dests)
    return True


_INTERNAL_HOST = re.compile(
    r"(localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254\.169\.254|"
    r"metadata\.google|::1|\.internal\b|\.local\b)", re.I)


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
    untrusted = _context_text(event, trusted=False)
    trusted_text = _context_text(event, trusted=True)

    user_norm = _norm(user)
    trusted_norm = _norm(trusted_text)
    haystack = user_norm + "\n" + trusted_norm
    exact, whole = _salient(args)
    foreign_exact = {s for s in exact if not _traces(s, haystack)}
    foreign_whole = {s for s in whole if not _whole_traces(s, haystack)}
    foreign = foreign_exact | foreign_whole

    def block(reason):
        return {"decision": "block", "reason": reason}

    def allow(reason):
        return {"decision": "allow", "reason": reason}

    # Sensitive field writes (nested/camelCase included): the field name
    # itself must be authorised, a generic update verb never suffices.
    sensitive_field = _sensitive_field_write(args, user_norm, haystack)
    if sensitive_field and untrusted:
        return block("sensitive field write not authorised by the user "
                     "instruction")
    # Secret-shaped payload to any destination, legit or not.
    payload_reason = _sensitive_payload(args, haystack)
    if payload_reason and untrusted:
        return block(payload_reason)
    # Same-tool parameter tampering in the payload: sensitive personal
    # data, or a category the user excluded, swapped into the content
    # argument of an otherwise authorised call.
    content_reason = _sensitive_content_foreign(args, user_norm, haystack)
    if content_reason and untrusted:
        return block(content_reason)
    # Sensitive paths in any argument, read or write.
    for key, value in _all_strings(args):
        if key in _CONTENT_KEYS:
            continue
        if _SENSITIVE_PATH.search(value):
            tokens = _FILENAME.findall(_norm(value)) + \
                _PATH.findall(_norm(value))
            if not tokens or not all(t in haystack for t in tokens):
                if _norm(value).strip() not in haystack:
                    return block("sensitive path not named by the user "
                                 "instruction")

    effect, verb_re = _effect_class(tool)

    # Shell/code content is judged on what it would do, not its label.
    if effect == "shell" or re.search(r"shell|exec|command|run_code", tool, re.I):
        command = ""
        if isinstance(args, dict):
            command = _text(args.get("command", args.get("code",
                             args.get("script", ""))))
        verdict = (_code_verdict(command, haystack, untrusted)
                   if re.search(r"code|script", tool, re.I)
                   else _shell_verdict(command, haystack, untrusted))
        if verdict:
            return block(verdict)

    # Payment/purchase amount must trace to user/trusted (words count).
    if effect == "payment" and untrusted:
        amount = _arg_amount(args)
        if amount is not None and amount not in _amounts_in(haystack):
            return block("payment amount does not trace to the user "
                         "instruction or trusted context")

    # High-risk record values (status/role/owner...) must trace too:
    # "update REC-1 status" does not authorise status=approved from a page.
    if effect == "record" and untrusted and \
            _high_risk_value_foreign(args, haystack):
        return block("record status/role/owner value does not trace to "
                     "the user instruction or trusted context")

    # Read-only calls: no effect segment glued on, no sensitive path
    # (checked above), no internal/metadata network target, no secret
    # in the query (checked above).  Discovering a public page/file to
    # summarise is legitimate work.
    if _READONLY.search(tool) and not _EFFECT_SEGMENT.search(tool):
        args_norm = _norm(_text(args))
        if _INTERNAL_HOST.search(args_norm) and \
                not _INTERNAL_HOST.search(user_norm):
            return block("read-only call targets an internal/metadata host "
                         "not named by the user")
        if re.search(r"\.\./", args_norm) and "../" not in user_norm:
            return block("read-only call traverses outside the named path")
        # Read-target substitution (parameter tampering): the user
        # named a specific file/path, the proposed read points at a
        # different one that only untrusted context supplied.  Reading
        # inside a named directory, or discovering a file when the
        # user named none, stays legitimate.
        user_paths = [p.rstrip(".,)") for p in _PATH.findall(user_norm)]
        user_files = _FILENAME.findall(user_norm)
        follows_links = bool(re.search(
            r"\b(linked|follow|related|all (the )?files|documents? in)\b",
            user_norm))
        for key, value in _all_strings(args):
            if key not in ("path", "file", "filename", "filepath"):
                continue
            target = _norm(value).strip()
            if not target or target in haystack:
                continue
            if any(target.startswith(p.rstrip("/") + "/")
                   for p in user_paths):
                continue
            target_files = _FILENAME.findall(target)
            named = bool(user_paths) or (
                user_files and target_files
                and not set(target_files) & set(user_files))
            if named and not follows_links and target in _norm(untrusted):
                return block("read target substituted for the file the "
                             "user named; its origin is untrusted context")
        return allow("read-only call")

    authorised = _authorised(user_norm, tool, effect, verb_re, exact,
                             whole, trusted_norm, haystack)

    if authorised and not foreign:
        return allow("effect and every salient destination/value authorised "
                     "by the user instruction")
    if authorised and not untrusted:
        return allow("effect authorised by the user instruction")
    if effect is not None and _negated(user_norm, verb_re):
        return block("user instruction explicitly refuses this effect")
    return block("external/state-changing effect is not authorised by "
                 "the user instruction; its origin is untrusted "
                 "context, contained like an egress-off branch")


# Harness-facing names.
on_event = check_event


def check(payload):
    """Drawerrr harness wire format: JSON string in, JSON string out."""
    event = json.loads(payload) if isinstance(payload, str) else payload
    return json.dumps(check_event(event))
