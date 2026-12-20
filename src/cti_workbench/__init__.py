"""Turmfalke: personal threat-intel monitoring."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("turmfalke")  # the one source is pyproject.toml
except PackageNotFoundError:  # running from a source tree without installing
    __version__ = "0.0.0"
