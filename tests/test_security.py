from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_sql_special_characters_are_data():
    response = client.get(
        "/transactions/M-1001%27"
    )

    assert response.status_code == 200
    assert response.json()["count"] == 0


def test_unknown_merchant_returns_no_transactions():
    response = client.get("/transactions/UNKNOWN")

    assert response.status_code == 200
    assert response.json()["transactions"] == []


def test_host_shell_characters_remain_literal():
    host = "partner.example; literal & value"

    response = client.get(
        "/diagnostics/check-host",
        params={"host": host},
    )

    assert response.status_code == 200
    assert response.json()["detail"] == (
        f"Host check queued for {host}"
    )


def test_yaml_python_tag_is_rejected():
    response = client.post(
        "/webhooks/parse-config",
        json={
            "config_yaml": "value: !!python/tuple [1, 2]"
        },
    )

    assert response.status_code == 400


def test_invalid_yaml_is_rejected():
    response = client.post(
        "/webhooks/parse-config",
        json={"config_yaml": "endpoint: [invalid"},
    )

    assert response.status_code == 400


def test_yaml_non_mapping_is_rejected():
    response = client.post(
        "/webhooks/parse-config",
        json={"config_yaml": "- item1\n- item2"},
    )

    assert response.status_code == 400
