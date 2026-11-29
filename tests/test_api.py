import pandas as pd
from fastapi.testclient import TestClient

from ghostnet.api.main import app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/api/health")

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "GHOSTNET API"
    assert isinstance(data["frozen_model"], bool)


def test_dashboard_endpoint():
    response = client.get("/dashboard/")

    assert response.status_code == 200
    assert "GHOSTNET" in response.text


def test_rejects_non_csv_upload():
    response = client.post(
        "/api/analyze",
        files={"file": ("traffic.txt", b"invalid data", "text/plain")},
    )

    assert response.status_code == 400
    assert "CSV" in response.json()["detail"]


def test_rejects_csv_with_only_one_flow():
    csv_data = "src_ip,dst_ip,bytes,packets\n10.0.0.1,10.0.1.1,100,5\n"

    response = client.post(
        "/api/analyze",
        files={"file": ("one_flow.csv", csv_data, "text/csv")},
    )

    assert response.status_code == 400
    assert "At least two" in response.json()["detail"]


def test_adaptive_csv_analysis():
    data = pd.DataFrame({
        "src_ip": [f"10.0.0.{i}" for i in range(1, 31)],
        "dst_ip": [f"10.0.1.{i}" for i in range(1, 31)],
        "bytes": [100 + i * 3 for i in range(30)],
        "packets": [5 + i for i in range(30)],
        "duration": [0.1 + i * 0.02 for i in range(30)],
    })

    response = client.post(
        "/api/analyze",
        files={
            "file": (
                "synthetic_flows.csv",
                data.to_csv(index=False),
                "text/csv",
            )
        },
    )

    assert response.status_code == 200
    result = response.json()

    assert result["dataset"]["analysis_mode"] == "adaptive_isolation_forest"
    assert result["dataset"]["total_flows"] == 30
    assert result["summary"]["anomalies"] >= 0
    assert len(result["flows"]) == 30
    assert len(result["investigations"]) == 10
    assert "not proof" in result["notice"]
