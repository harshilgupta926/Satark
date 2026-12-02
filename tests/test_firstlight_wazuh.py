from __future__ import annotations

import base64
import json
from io import BytesIO

import pytest

import firstlight_wazuh as wazuh


def hit(*, doc_id="abc-1", index="wazuh-alerts-4.x-2026.10.20", timestamp="2026-10-20T08:00:00.000Z"):
    return {
        "_id": doc_id,
        "_index": index,
        "_source": {
            "@timestamp": timestamp,
            "rule": {"id": "5710", "level": 8, "description": "Multiple authentication failures", "groups": ["authentication_failed"]},
            "agent": {"id": "004", "name": "lab-workstation"},
            "manager": {"name": "wazuh-manager"},
            "data": {"srcip": "192.0.2.10"},
            "location": "EventChannel",
            "decoder": {"name": "windows_eventchannel"},
            "full_log": "Example lab alert",
        },
    }


def config(**overrides):
    values = {
        "base_url": "https://wazuh-indexer.internal:9200",
        "username": "firstlight-reader",
        "password": "not-a-real-secret",
        "index_pattern": "wazuh-alerts-*",
        "timeout_seconds": 8,
        "allow_http": False,
        "allowed_agent_ids": ("004",),
    }
    values.update(overrides)
    return wazuh.WazuhIndexerConfig(**values)


def test_normalize_alert_preserves_provenance_and_stable_identity():
    first = wazuh.normalize_alert(hit())
    second = wazuh.normalize_alert(hit())
    assert first["event_id"] == second["event_id"]
    assert first["source"] == "wazuh"
    assert first["kind"] == "security_alert"
    assert first["timestamp"] == "2026-10-20T08:00:00.000Z"
    assert first["details"]["rule_id"] == "5710"
    assert first["details"]["agent_name"] == "lab-workstation"
    assert len(first["provenance"]["source_record_sha256"]) == 64
    assert first["provenance"]["provider"] == "wazuh-indexer"
    assert "source_snapshot_json" not in first
    preserved = wazuh.normalize_alert(hit(), include_source_snapshot=True)
    snapshot = preserved["source_snapshot_json"]
    assert json.loads(snapshot) == hit()["_source"]
    import hashlib
    assert hashlib.sha256(snapshot.encode("utf-8")).hexdigest() == preserved["provenance"]["source_record_sha256"]


def test_normalize_alert_rejects_naive_or_missing_timestamp():
    with pytest.raises(ValueError, match="timezone"):
        wazuh.normalize_alert(hit(timestamp="2026-10-20T08:00:00"))
    malformed = hit()
    del malformed["_source"]["@timestamp"]
    with pytest.raises(ValueError, match="timestamp"):
        wazuh.normalize_alert(malformed)


def test_config_requires_https_by_default(monkeypatch):
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_URL", "http://wazuh-indexer:9200")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_USERNAME", "reader")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_PASSWORD", "secret")
    monkeypatch.delenv("FIRSTLIGHT_WAZUH_ALLOW_HTTP", raising=False)
    with pytest.raises(wazuh.WazuhConfigurationError, match="HTTPS"):
        wazuh.WazuhIndexerConfig.from_env()


def test_config_requires_an_explicit_agent_allowlist(monkeypatch):
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_URL", "https://wazuh-indexer:9200")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_USERNAME", "reader")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_PASSWORD", "secret")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEX_PATTERN", "wazuh-alerts-*")
    monkeypatch.delenv("FIRSTLIGHT_WAZUH_ALLOWED_AGENT_IDS", raising=False)
    with pytest.raises(wazuh.WazuhConfigurationError, match="ALLOWED_AGENT_IDS"):
        wazuh.WazuhIndexerConfig.from_env()


def test_config_rejects_credentials_in_url_and_unsafe_index(monkeypatch):
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_URL", "https://reader:secret@wazuh-indexer:9200")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_USERNAME", "reader")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_PASSWORD", "secret")
    with pytest.raises(wazuh.WazuhConfigurationError):
        wazuh.WazuhIndexerConfig.from_env()
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_URL", "https://wazuh-indexer:9200")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_USERNAME", "reader")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_PASSWORD", "secret")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEX_PATTERN", "../other-index")
    with pytest.raises(wazuh.WazuhConfigurationError, match="index pattern"):
        wazuh.WazuhIndexerConfig.from_env()


def test_fetch_alerts_sends_bounded_query_and_basic_auth(monkeypatch):
    seen = {}

    class Response(BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    def fake_urlopen(request, timeout, ca_bundle=None):
        seen["url"] = request.full_url
        seen["ca_bundle"] = ca_bundle
        seen["timeout"] = timeout
        seen["auth"] = request.get_header("Authorization")
        seen["payload"] = json.loads(request.data)
        return Response(json.dumps({"hits": {"hits": [hit()]}}).encode())

    monkeypatch.setattr(wazuh, "_open_url", fake_urlopen)
    result = wazuh.WazuhIndexerClient(config()).fetch_alerts(limit=10, since="2026-10-20T00:00:00Z", until="2026-10-20T23:59:00Z", offset=20, order="desc")
    assert len(result) == 1
    assert seen["url"] == "https://wazuh-indexer.internal:9200/wazuh-alerts-*/_search"
    assert seen["timeout"] == 8
    assert seen["ca_bundle"] is None
    assert seen["auth"] == "Basic " + base64.b64encode(b"firstlight-reader:not-a-real-secret").decode()
    assert seen["payload"]["size"] == 10
    assert seen["payload"]["from"] == 20
    assert {"terms": {"agent.id": ["004"]}} in seen["payload"]["query"]["bool"]["filter"]
    assert {"range": {"@timestamp": {"gte": "2026-10-20T00:00:00.000Z", "lte": "2026-10-20T23:59:00.000Z"}}} in seen["payload"]["query"]["bool"]["filter"]
    assert seen["payload"]["track_total_hits"] is False
    assert seen["payload"]["sort"][0]["@timestamp"]["order"] == "desc"


def test_point_in_time_pages_use_search_after_and_close_snapshot(monkeypatch):
    requests = []
    responses = [
        {"pit_id": "pit-start", "_shards": {"total": 1, "successful": 1, "failed": 0}},
        {"pit_id": "pit-renewed", "timed_out": False, "_shards": {"total": 1, "successful": 1, "failed": 0},
         "hits": {"hits": [{**hit(), "sort": ["2026-10-20T08:00:00.000Z", 17]}]}},
        {"succeeded": True},
    ]

    class Response(BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    def fake_urlopen(request, timeout, ca_bundle=None):
        requests.append(request)
        return Response(json.dumps(responses.pop(0)).encode())

    monkeypatch.setattr(wazuh, "_open_url", fake_urlopen)
    client = wazuh.WazuhIndexerClient(config())
    pit_id = client.open_point_in_time()
    assert pit_id == "pit-start"
    assert requests[0].full_url.endswith("/wazuh-alerts-*/_search/point_in_time?keep_alive=5m")

    events, cursor, renewed_pit = client.fetch_alert_page(
        pit_id=pit_id, limit=10, since="2026-10-20T00:00:00Z",
        until="2026-10-20T23:59:00Z", include_source_snapshot=True,
    )
    assert len(events) == 1
    assert "source_snapshot_json" in events[0]
    assert cursor == ["2026-10-20T08:00:00.000Z", 17]
    assert renewed_pit == "pit-renewed"
    query = json.loads(requests[1].data)
    assert requests[1].full_url == "https://wazuh-indexer.internal:9200/_search"
    assert query["pit"] == {"id": "pit-start", "keep_alive": "5m"}
    assert "from" not in query
    assert query["sort"][0]["@timestamp"]["order"] == "asc"

    client.close_point_in_time(renewed_pit)
    assert requests[2].get_method() == "DELETE"
    assert requests[2].full_url.endswith("/_search/point_in_time")
    assert json.loads(requests[2].data) == {"pit_id": "pit-renewed"}


def test_point_in_time_rejects_invalid_cursor_before_network_access(monkeypatch):
    monkeypatch.setattr(wazuh, "_open_url", lambda *args, **kwargs: pytest.fail("invalid cursor must not reach the indexer"))
    client = wazuh.WazuhIndexerClient(config())
    with pytest.raises(ValueError, match="valid JSON sort values"):
        client.fetch_alert_page(pit_id="pit", search_after=["2026-10-20T08:00:00Z", float("nan")])
    with pytest.raises(ValueError, match="keep_alive"):
        client.open_point_in_time(keep_alive="1h")


@pytest.mark.parametrize("response", [
    {"pit_id": "partial-pit", "_shards": {"total": 2, "successful": 1, "failed": 1}},
    {"pit_id": "missing-shards"},
])
def test_point_in_time_rejects_partial_indexer_snapshot(response, monkeypatch):
    class FakeResponse(BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    responses = [response, {"succeeded": True}]
    monkeypatch.setattr(wazuh, "_open_url", lambda *args, **kwargs: FakeResponse(json.dumps(responses.pop(0)).encode()))
    client = wazuh.WazuhIndexerClient(config())
    with pytest.raises(wazuh.WazuhConnectorError, match="complete point-in-time"):
        client.open_point_in_time()


def test_point_in_time_rejects_timed_out_search_page(monkeypatch):
    class FakeResponse(BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    monkeypatch.setattr(wazuh, "_open_url", lambda *args, **kwargs: FakeResponse(json.dumps({
        "timed_out": True, "_shards": {"total": 1, "successful": 1, "failed": 0},
        "hits": {"hits": []},
    }).encode()))
    with pytest.raises(wazuh.WazuhConnectorError, match="incomplete or timed-out"):
        wazuh.WazuhIndexerClient(config()).fetch_alert_page(pit_id="pit")


@pytest.mark.parametrize("limit", [0, -1, 501, True])
def test_fetch_alerts_rejects_unbounded_page_sizes(limit):
    with pytest.raises(ValueError, match="limit"):
        wazuh.WazuhIndexerClient(config()).fetch_alerts(limit=limit)


def test_fetch_alerts_fails_closed_on_malformed_hit(monkeypatch):
    class Response(BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    monkeypatch.setattr(wazuh, "_open_url", lambda *args, **kwargs: Response(b'{"hits":{"hits":[{"_source":{}}]}}'))
    with pytest.raises(wazuh.WazuhConnectorError, match="malformed"):
        wazuh.WazuhIndexerClient(config()).fetch_alerts()

def test_config_accepts_explicit_private_indexer_ca_bundle(monkeypatch, tmp_path):
    ca_file = tmp_path / "wazuh-root-ca.pem"
    ca_file.write_text("test CA placeholder", encoding="utf-8")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_URL", "https://wazuh-indexer:9200")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_USERNAME", "reader")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_PASSWORD", "secret")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_ALLOWED_AGENT_IDS", "004")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_CA_BUNDLE", str(ca_file))
    config_from_env = wazuh.WazuhIndexerConfig.from_env()
    assert config_from_env.ca_bundle == str(ca_file)


def test_config_rejects_missing_private_indexer_ca_bundle(monkeypatch, tmp_path):
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_URL", "https://wazuh-indexer:9200")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_USERNAME", "reader")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_PASSWORD", "secret")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_ALLOWED_AGENT_IDS", "004")
    monkeypatch.setenv("FIRSTLIGHT_WAZUH_INDEXER_CA_BUNDLE", str(tmp_path / "missing.pem"))
    with pytest.raises(wazuh.WazuhConfigurationError, match="CA file"):
        wazuh.WazuhIndexerConfig.from_env()
