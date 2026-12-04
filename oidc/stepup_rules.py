"""Rules for STEP_UP settings, shared by the system check and the URL
builder."""

from typing import Optional


def text_problem(block, key: str, optional: bool = False) -> Optional[str]:
    """Claim names are compared exactly, so padding makes them never match."""
    value = block.get(key)
    if optional and value is None:
        return None
    if value is not None and not isinstance(value, str):
        return f"STEP_UP[{key!r}] must be a string"
    if not value:
        return f"STEP_UP[{key!r}] is unset"
    if not value.strip() or value != value.strip():
        return f"STEP_UP[{key!r}] must be text with no space at either end"
    return None


def prompt_problem(block) -> Optional[str]:
    """``""`` means no prompt at run time, as ``None`` does. With ``none``
    the provider shows no prompt, so the user cannot prove a factor."""
    if block.get("PROMPT") in (None, ""):
        return None
    problem = text_problem(block, "PROMPT")
    if problem:
        return problem
    if "none" in block["PROMPT"].split():
        return "STEP_UP['PROMPT'] must not include none"
    return None
