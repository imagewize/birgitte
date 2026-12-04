"""birgitte — AI sentry for nginx access logs."""

from importlib.metadata import PackageNotFoundError, version

# Single source of truth is `version` in pyproject.toml; never hardcode it here
# (0.4.0 and 0.5.0 shipped reporting 0.3.0 because this string was edited by hand).
try:
    __version__ = version("birgitte")
except PackageNotFoundError:  # running from a bare source tree, not installed
    __version__ = "0+unknown"
