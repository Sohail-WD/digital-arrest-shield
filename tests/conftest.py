import pytest

import detector


@pytest.fixture(autouse=True)
def clear_gemini_cache():
    """Each test mocks Gemini differently, so cached answers must not leak between tests."""
    detector.cached_gemini_analyze.cache_clear()
    yield
    detector.cached_gemini_analyze.cache_clear()
