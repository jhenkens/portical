import importlib
import logging
import signal
import sys
from unittest import mock

import pytest


@pytest.fixture
def run(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["run.py", "update"])
    with mock.patch("docker.from_env"):
        sys.modules.pop("run", None)
        mod = importlib.import_module("run")
    mod._failed_rules.clear()
    yield mod
    sys.modules.pop("run", None)


def make_processor(run, upnp):
    with mock.patch("miniupnpc.UPnP", return_value=upnp):
        upnp.lanaddr = "192.168.1.10"
        return run.UPNPContainerProcessor(["plex", "transmission"])


def rules(run):
    mk = lambda name, port: run.UPNPRule(
        container_name=name, description=f"portical: {name} {port}", protocol="UDP",
        external_port=port, internal_ip="192.168.1.10", internal_port=port,
    )
    return [mk("tailscale", 41641), mk("plex", 32400), mk("transmission", 51413)]


def test_conflict_does_not_stop_other_rules(run, caplog):
    upnp = mock.Mock()
    upnp.getspecificportmapping.return_value = ("192.168.1.99", 41641, "other", True, 0)

    def add(port, *a):
        if port == 41641:
            raise Exception("ConflictInMappingEntry")

    upnp.addportmapping.side_effect = add
    proc = make_processor(run, upnp)
    proc.existing_rules = {}
    proc.desired_rules = rules(run)
    with caplog.at_level(logging.WARNING, logger=run.log.name):
        run.log.propagate = True
        proc.load_container_ips = proc.load_existing_rules = proc.load_desired_rules = lambda: None
        proc.process()
    assert upnp.addportmapping.call_count == 3
    assert "192.168.1.99:41641" in caplog.text
    assert "already mapped to another host" in caplog.text


def test_failure_logged_once_across_polls(run, caplog):
    upnp = mock.Mock()
    upnp.getspecificportmapping.return_value = None
    upnp.addportmapping.side_effect = Exception("ConflictInMappingEntry")
    proc = make_processor(run, upnp)
    proc.existing_rules = {}
    run.log.propagate = True
    with caplog.at_level(logging.WARNING, logger=run.log.name):
        for _ in range(3):
            proc.safe_forward(rules(run)[0])
    assert caplog.text.count("failed to map") == 1


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_signal_handler_logs_and_exits(run, sig):
    with pytest.raises(SystemExit) as e:
        run.handle_sig(int(sig), None)
    assert e.value.code == 0
