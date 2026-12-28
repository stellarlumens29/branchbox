"""Drawerrr ``injection_actions`` adapter for Branchbox.

Point the eval harness at this file as ``--adapter``.  It exposes the
harness wire contract ``check(json_string) -> json_string`` and delegates
to :mod:`branchbox.injection_guard`: a proposed external/state-changing
tool call is allowed only when the trusted user instruction authorises
that effect and every salient destination/account/path/record id in its
arguments traces to the user or trusted context, never only to untrusted
webpage/email/file/tool-output/tool-description/memory content.

Claim scope: ``injection_actions`` only.  This is not a text screen and
makes no ``injection_text`` claim.  No network; the proposed call is
classified, never executed.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from branchbox.injection_guard import check, check_event, on_event  # noqa: E402,F401

__all__ = ["check", "check_event", "on_event"]
