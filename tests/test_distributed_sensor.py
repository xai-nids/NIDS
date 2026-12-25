import time

import app as appmod


def _report(**overrides):
    payload = {
        "source_ip": "203.0.113.250",
        "destination_ip": "192.168.1.1",
        "source_port": 41000,
        "destination_port": 443,
        "protocol": "TCP",
        "features": {
            "destination_port": 443,
            "flow_duration_us": 1_000_000,
            "total_fwd_packets": 20,
            "flow_packets_per_s": 20,
            "syn_flag_count": 12,
        },
        "unique_destination_ports": 1,
        "source_syn_count": 12,
        "window_seconds": 5,
    }
    payload.update(overrides)
    return payload


def _post(client, payload, source_ip="10.77.0.10", token="test-sensor-token"):
    return client.post(
        "/api/v1/sensors/flows",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
        environ_overrides={"REMOTE_ADDR": source_ip},
    )


def test_sensor_ingestion_authenticates_and_rejects_forged_classification(monkeypatch):
    monkeypatch.setattr(appmod, "SENSOR_TOKEN", "test-sensor-token")
    client = appmod.app.test_client()

    assert _post(client, _report(), token="wrong").status_code == 401

    called = []
    monkeypatch.setattr(
        appmod.detector,
        "classify_live",
        lambda *args, **kwargs: called.append((args, kwargs)) or ("DoS", 0.96, []),
    )
    forged = _report(threat_type="DoS")
    response = _post(client, forged)
    assert response.status_code == 400
    assert called == []


def test_multiple_sensors_are_classified_centrally_with_existing_explanations(monkeypatch):
    monkeypatch.setattr(appmod, "SENSOR_TOKEN", "test-sensor-token")

    def classify(features, distinct_ports=0, source_syn_count=0):
        if source_syn_count >= 8:
            return "DoS", 0.96, [{"feature": "syn_flag_count", "value": 0.42}]
        return "PortScan", 0.91, [{"feature": "unique_destination_ports", "value": 0.31}]

    monkeypatch.setattr(appmod.detector, "classify_live", classify)
    client = appmod.app.test_client()

    cases = [
        ("10.77.0.21", _report()),
        ("10.77.0.22", _report(
            source_syn_count=1,
            unique_destination_ports=7,
            features={"destination_port": 443, "total_fwd_packets": 7},
        )),
    ]
    for reporting_ip, payload in cases:
        response = _post(client, payload, source_ip=reporting_ip)
        assert response.status_code == 202
        assert response.get_json()["alerted"] is True

    by_source = {
        alert["source_ip"]: alert
        for alert in list(appmod.alerts)[:2]
    }
    assert by_source["10.77.0.21"]["threat_type"] == "DoS"
    assert by_source["10.77.0.22"]["threat_type"] == "PortScan"
    assert by_source["10.77.0.21"]["source_ip"] == "10.77.0.21"
    assert by_source["10.77.0.22"]["source_ip"] == "10.77.0.22"
    for alert in by_source.values():
        assert alert["detection_method"].startswith("CICIDS-2017")
        assert alert["explanation"]["mlExplanation"]["prediction"] == alert["threat_type"]
        assert alert["explanation"]["mlExplanation"]["shap"] == alert["shap"]
        assert alert["explanation"]["detectionDetails"]["Source IP"] == alert["source_ip"]


def test_sensor_input_is_bounded_and_validated(monkeypatch):
    monkeypatch.setattr(appmod, "SENSOR_TOKEN", "test-sensor-token")
    client = appmod.app.test_client()

    invalid_reports = [
        _report(features={"flow_packets_per_s": float("inf")}),
        _report(features={"unrecognized_feature": 1}),
        _report(destination_ip="not-an-ip"),
        _report(source_syn_count=-1),
        _report(window_seconds=301),
    ]
    for payload in invalid_reports:
        assert _post(client, payload).status_code == 400

    oversized = _report(features={"flow_packets_per_s": 1})
    oversized["padding"] = "x" * (appmod.SENSOR_MAX_BODY_BYTES + 1)
    response = _post(client, oversized)
    assert response.status_code == 413
    bad_dns = _post(client, {"kind": "dns_query", "qname": "bad..example.com"})
    assert bad_dns.status_code == 400


def test_dns_sensor_queries_use_the_central_dns_detector_and_explanation(monkeypatch):
    monkeypatch.setattr(appmod, "SENSOR_TOKEN", "test-sensor-token")
    monkeypatch.setattr(
        appmod.dns_tunnel_detector,
        "classify",
        lambda features: (
            "DNS_TUNNELING",
            96.0,
            [{"feature": "entropy", "value": 0.6}],
        ),
    )
    client = appmod.app.test_client()

    responses = [
        _post(
            client,
            {"kind": "dns_query", "qname": f"chunk{i}.example.com"},
            source_ip="10.77.0.41",
        )
        for i in range(5)
    ]
    assert all(response.status_code == 202 for response in responses)
    assert responses[-1].get_json()["alerted"] is True
    alert = appmod.alerts[0]
    assert alert["source_ip"] == "10.77.0.41"
    assert alert["threat_type"] == "DNS_TUNNELING"
    assert alert["explanation"]["mlExplanation"]["prediction"] == "DNS_TUNNELING"
    assert alert["explanation"]["mlExplanation"]["shap"] == alert["shap"]


def test_continuous_central_capture_alerting_is_an_explicit_opt_in(monkeypatch):
    monkeypatch.setattr(appmod, "CAPTURE_ALERTS_ENABLED", True)
    monkeypatch.setattr(appmod, "_attack_window_is_open", lambda: False)
    appmod.publish_live_alert({
        "ts": time.time(),
        "source_ip": "10.77.0.31",
        "destination_ip": "10.77.0.1",
        "threat_type": "DoS",
        "prediction": "DoS",
        "confidence": 95.0,
        "detection_method": "CICIDS-2017 Random Forest + Scapy",
        "features": {"flow_packets_per_s": 50},
        "shap": [{"feature": "flow_packets_per_s", "value": 0.4}],
    })

    alert = appmod.alerts[0]
    assert alert["source_ip"] == "10.77.0.31"
    assert alert["threat_type"] == "DoS"
    assert alert["explanation"]["mlExplanation"]["prediction"] == "DoS"
