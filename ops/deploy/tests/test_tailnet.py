"""A removed node's device out of the tailnet (tailnet.py), against recorded answers (fixtures/api.json)."""

import pytest

import fake_api
from oy_deploy import api, tailnet
from test_addnode import network

TS = tailnet.API


@pytest.fixture
def token(monkeypatch):
    monkeypatch.setenv(tailnet.CLIENT_ENV[0], "FAKE-client-id")
    monkeypatch.setenv(tailnet.CLIENT_ENV[1], "FAKE-client-secret")


def hub4(mesh="100.64.0.4:7400"):
    s = network()
    n = s.node("hub-8")
    n.mesh = mesh
    return s, n


def test_the_device_of_its_tailnet_address_is_deleted(monkeypatch, token):
    fake = fake_api.install(monkeypatch, "tailscale")
    s, n = hub4()
    lines = []
    assert tailnet.remove_device(s, n, log=lines.append)
    assert fake.writes() == [("POST", f"{TS}/oauth/token", {"client_id": "FAKE-client-id", "client_secret": "FAKE-client-secret",
                                                           "grant_type": "client_credentials"}),
                             ("DELETE", f"{TS}/device/dev-4", None)]
    assert fake.tokens == {"", "FAKE-bearer"}, "the client's secret only in the form, never a bearer"
    assert lines == ["hub-8: device dev-4 deleted from the tailnet"]


def test_by_name_without_an_address_and_a_dry_run_deletes_nothing(monkeypatch, token):
    fake = fake_api.install(monkeypatch, "tailscale")
    s, n = hub4("hub-8:7400")
    lines = []
    assert tailnet.remove_device(s, n, log=lines.append, dry_run=True)
    assert [m for m, _, _ in fake.writes()] == ["POST"], "the token exchange only (no change in the tailnet)"
    assert lines == [f"DELETE {TS}/device/dev-4  # hub-8: device out of the tailnet"]


def test_gone_already_is_done(monkeypatch, token):
    fake = fake_api.install(monkeypatch, "tailscale")
    s, n = hub4("100.64.0.44:7400")
    lines = []
    assert tailnet.remove_device(s, n, log=lines.append) and [m for m, _, _ in fake.writes()] == ["POST"]
    assert "deleted already" in lines[0]


def test_two_devices_of_one_name_are_refused():
    devices = [{"id": "a", "hostname": "hub-8"}, {"id": "b", "name": "hub-8.tail0000.ts.net"}]
    with pytest.raises(api.Failed, match="2 devices"):
        tailnet.device_of(devices, "hub-8", "")
    assert tailnet.device_of(devices + [{"id": "c", "hostname": "hub-8-1"}], "hub-10", "") is None


def test_the_client_from_one_password_manager_read(monkeypatch):
    for k in tailnet.CLIENT_ENV:
        monkeypatch.delenv(k, raising=False)
    s, _ = hub4()
    s.tailscale_oauth_command = ["printf", "FAKE-client-id,FAKE-client-secret\\n"]
    assert tailnet.oauth_client(s) == ("FAKE-client-id", "FAKE-client-secret")
    s.tailscale_oauth_command = ["printf", "FAKE-client-id\\n"]
    with pytest.raises(api.Failed, match="two values"):
        tailnet.oauth_client(s)


def test_without_a_client_a_note_and_no_call(monkeypatch):
    for k in tailnet.CLIENT_ENV:
        monkeypatch.delenv(k, raising=False)
    fake = fake_api.install(monkeypatch)
    s, n = hub4()
    lines = []
    assert not tailnet.remove_device(s, n, log=lines.append)
    assert fake.calls == [] and "delete it in the admin console" in lines[0]
