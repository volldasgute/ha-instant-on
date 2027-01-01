"""Fixtures."""

from unittest.mock import AsyncMock, patch

import pytest

from .fake_cloud import FakeCloud

BASE = "custom_components.hpe_instant_on"


@pytest.fixture(autouse=True)
def _custom_integrations(request):
    if "hass" in request.fixturenames:
        request.getfixturevalue("enable_custom_integrations")


@pytest.fixture
def cloud():
    """The fake cloud behind every session, with all other network access switched off."""
    fake = FakeCloud()
    with (
        patch(f"{BASE}.async_create_clientsession", return_value=fake),
        patch(f"{BASE}.config_flow.async_create_clientsession", return_value=fake),
        patch(f"{BASE}.names.ClientNamer._download_oui", AsyncMock()),
        patch(f"{BASE}.names.reverse_dns", return_value=None),
        patch(f"{BASE}.names.netbios_name", return_value=None),
    ):
        yield fake
