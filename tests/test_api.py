"""Tests for the REST API endpoints."""

import pytest
from httpx import AsyncClient, ASGITransport
from src.api.main import app


@pytest.fixture
async def client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.mark.asyncio
async def test_health_check(client):
    resp = await client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert "timestamp" in data


@pytest.mark.asyncio
async def test_get_stats(client):
    resp = await client.get("/api/stats")
    assert resp.status_code == 200
    data = resp.json()
    assert "detection" in data
    assert "alerts" in data


@pytest.mark.asyncio
async def test_get_alerts(client):
    resp = await client.get("/api/alerts")
    assert resp.status_code == 200
    data = resp.json()
    assert "alerts" in data
    assert isinstance(data["alerts"], list)


@pytest.mark.asyncio
async def test_get_threats(client):
    resp = await client.get("/api/threats")
    assert resp.status_code == 200
    data = resp.json()
    assert "threats" in data


@pytest.mark.asyncio
async def test_model_info(client):
    resp = await client.get("/api/model/info")
    assert resp.status_code == 200
    data = resp.json()
    assert "version" in data
    assert "is_trained" in data


@pytest.mark.asyncio
async def test_acknowledge_nonexistent_alert(client):
    resp = await client.post("/api/alerts/ALT-999999/acknowledge")
    assert resp.status_code == 404
