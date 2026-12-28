"""Docker-based integration tests for SQL collectors.

A test file here uses ``@pytest.mark.integration`` and starts a real
database container via ``docker run`` (no testcontainers / pytest-docker
dependency: these tests are intentionally heavyweight and rare).
PostgreSQL is the only database that has one so far.

The default test run includes them, in CI as well. To run them alone:

    uv run pytest tests/integration/test_sql/ -m integration

They skip when the container cannot be started or the database driver is
not installed.
"""
