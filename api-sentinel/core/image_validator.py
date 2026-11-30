"""Validation of container image references (FR-01).

Accepts the usual Docker/OCI grammar::

    [registry[:port]/]repository[:tag][@sha256:<digest>]

This is a security boundary: the validated string is passed to Trivy as a
single argv element (never through a shell), and references that start with
``-`` are rejected so they cannot be parsed as scanner options.
"""
from __future__ import annotations

import re

MAX_REFERENCE_LENGTH = 255

_REPO_COMPONENT = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*")
_HOST_LABEL = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?"
_HOST = re.compile(rf"{_HOST_LABEL}(?:\.{_HOST_LABEL})*(?::[0-9]{{1,5}})?")
_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_DIGEST = re.compile(r"(?:sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128})")


class ImageReferenceError(ValueError):
    """Raised when an image reference is empty or malformed."""


def validate_image_reference(reference: str) -> str:
    """Return the stripped reference if valid, otherwise raise ImageReferenceError."""
    if not isinstance(reference, str):
        raise ImageReferenceError("Image reference must be text.")
    ref = reference.strip()
    if not ref:
        raise ImageReferenceError("Image reference is empty.")
    if len(ref) > MAX_REFERENCE_LENGTH:
        raise ImageReferenceError(f"Image reference exceeds {MAX_REFERENCE_LENGTH} characters.")
    if not ref.isascii() or any(ch.isspace() or ord(ch) < 32 for ch in ref):
        raise ImageReferenceError("Image reference must not contain whitespace or non-ASCII characters.")
    if ref.startswith("-"):
        raise ImageReferenceError("Image reference must not start with '-'.")

    name, sep, digest = ref.partition("@")
    if sep and not _DIGEST.fullmatch(digest):
        raise ImageReferenceError("Digest must look like sha256:<64 hex characters>.")
    if not name:
        raise ImageReferenceError("Image reference has no repository name.")

    # A ':' after the last '/' separates the tag; earlier colons belong to a registry port.
    last_slash = name.rfind("/")
    colon = name.find(":", last_slash + 1)
    if colon != -1:
        path, tag = name[:colon], name[colon + 1:]
        if not _TAG.fullmatch(tag):
            raise ImageReferenceError(f"Invalid tag: {tag!r}.")
    else:
        path = name

    components = path.split("/")
    if len(components) > 1 and _looks_like_registry_host(components[0]):
        if not _HOST.fullmatch(components[0]):
            raise ImageReferenceError(f"Invalid registry host: {components[0]!r}.")
        components = components[1:]
    for component in components:
        if not _REPO_COMPONENT.fullmatch(component):
            raise ImageReferenceError(
                f"Invalid repository component {component!r}: use lowercase letters, digits, '.', '_' or '-'."
            )
    return ref


def is_valid_image_reference(reference: str) -> bool:
    try:
        validate_image_reference(reference)
    except ImageReferenceError:
        return False
    return True


def _looks_like_registry_host(component: str) -> bool:
    return "." in component or ":" in component or component == "localhost"
