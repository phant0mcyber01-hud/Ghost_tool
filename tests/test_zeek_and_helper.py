"""Tests for ZeekAdapter (dns.log & conn.log) and restricted nsm_helper protocol."""

import json

from nsm.collectors.zeek_adapter import ZeekAdapter
from nsm.helper.client import HelperClient
from nsm.helper.nsm_helper import handle_request


def test_zeek_dns_and_conn_logs(tmp_path) -> None:
    dns_log = tmp_path / "dns.log"
    conn_log = tmp_path / "conn.log"

    dns_log.write_text(
        json.dumps({"query": "example.org", "qtype_name": "A"}) + "\n",
        encoding="utf-8",
    )
    conn_log.write_text(
        json.dumps(
            {
                "id.orig_h": "192.168.1.10",
                "id.orig_p": 51234,
                "id.resp_h": "93.184.216.34",
                "id.resp_p": 443,
                "proto": "tcp",
                "conn_state": "SF",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    adapter = ZeekAdapter(str(tmp_path))
    assert adapter.is_configured()

    dns = adapter.read_new_dns_queries()
    assert len(dns) == 1
    assert dns[0].query_name == "example.org"
    assert adapter.read_new_dns_queries() == []

    conns = adapter.read_new_connections()
    assert len(conns) == 1
    assert conns[0].protocol == "TCP"
    assert conns[0].remote_address == "93.184.216.34"
    assert conns[0].remote_port == 443
    assert adapter.read_new_connections() == []


def test_helper_whitelist_and_rejection() -> None:
    ping_resp = json.loads(handle_request(json.dumps({"action": "ping"})))
    assert ping_resp["ok"] is True
    assert ping_resp["status"] == "alive"

    bad_action = json.loads(handle_request(json.dumps({"action": "exec_shell"})))
    assert bad_action["ok"] is False
    assert bad_action["error"] == "action_not_allowed"

    bad_json = json.loads(handle_request("{broken"))
    assert bad_json["ok"] is False
    assert bad_json["error"] == "invalid_json"


def test_helper_client_graceful_fallback(tmp_path) -> None:
    client = HelperClient(socket_path=str(tmp_path / "missing.sock"))
    assert client.is_available() is False
    assert client.ping() is False
    assert client.get_connections() is None
    assert client.get_neighbors() is None
