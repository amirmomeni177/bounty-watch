import pytest
from scan import extract_endpoints

def test_extract_endpoints_with_host_and_relative_path():
    # Relative path without leading slash should be correctly prefixed with host and slash
    text = '<script src="api/v1/script.js"></script>'
    host = "example.com"
    result = extract_endpoints(text, host)
    assert "example.com/api/v1/script.js" in result

def test_extract_endpoints_with_host_and_slash_path():
    # Relative path with leading slash should be correctly prefixed with host
    text = '<script src="/api/v2/script.js"></script>'
    host = "example.org"
    result = extract_endpoints(text, host)
    assert "example.org/api/v2/script.js" in result

def test_extract_endpoints_without_host():
    # When no host is provided, the path should be returned as-is (lower‑cased, no host prefix)
    text = '<script src="/API/V3/script.js"></script>'
    result = extract_endpoints(text, "")
    assert "api/v3/script.js" in result