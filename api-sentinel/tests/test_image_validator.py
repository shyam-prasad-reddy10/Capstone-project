import pytest

from core.image_validator import ImageReferenceError, is_valid_image_reference, validate_image_reference


@pytest.mark.parametrize("ref", [
    "nginx", "nginx:1.25", "python:3.11-slim", "node:20-alpine", "library/ubuntu:22.04",
    "ghcr.io/org/app:v1.2.3", "localhost:5000/team/app:dev", "registry.example.com:8443/a/b/c",
    "nginx@sha256:" + "a" * 64, "ghcr.io/org/app:1.0@sha256:" + "b" * 64,
])
def test_valid_references(ref):
    assert validate_image_reference(ref) == ref


def test_reference_is_stripped():
    assert validate_image_reference("  nginx:1.25  ") == "nginx:1.25"


@pytest.mark.parametrize("ref", [
    "", "   ", "nginx:", ":1.25", "Nginx:1.25", "nginx; rm -rf /", "nginx && id", "nginx:1.25 extra",
    "-evil", "--output=/etc/passwd", "https://nginx", "a//b", "nginx::1", "nginx@sha256:short",
    "nginx@md5:" + "a" * 32, "nginx\nfoo", "ngínx", "a" * 300, "$(whoami)", "`id`",
])
def test_invalid_references(ref):
    assert not is_valid_image_reference(ref)
    with pytest.raises(ImageReferenceError):
        validate_image_reference(ref)


def test_non_string_rejected():
    with pytest.raises(ImageReferenceError):
        validate_image_reference(None)
