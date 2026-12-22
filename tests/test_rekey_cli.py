"""`deadrop rekey` CLI against the in-process API: `rekey all` preflight and namespace lookup."""

import json

import pytest
from fastapi.testclient import TestClient

from deadrop import api, cli
from deadrop.config import GlobalConfig, NamespaceConfig

ADMIN = {"X-Admin-Token": "test-admin-token"}
PIN = "424242"


@pytest.fixture
def server(monkeypatch, tmp_path):
    """Route the CLI's httpx calls to the app; local config under tmp_path."""
    client = TestClient(api.app)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(cli, "get_config", lambda: GlobalConfig(url="http://testserver"))
    fail = {}

    def request(method, url, *, headers=None, json=None, timeout=None):
        if any(part in url for part in fail):
            return client.request(method, "/no-such-route", headers=headers)
        return client.request(method, url, headers=headers, json=json)

    monkeypatch.setattr(cli.httpx, "request", request)
    client.fail = fail
    return client


def _namespace(client, display_name, names, pins=()):
    ns = client.post(
        "/admin/namespaces", headers=ADMIN, json={"metadata": {"display_name": display_name}}
    ).json()
    cfg = NamespaceConfig(ns=ns["ns"], secret=ns["secret"], display_name=display_name)
    ids = {}
    for name in names:
        body = {"metadata": {"display_name": name}}
        if name in pins:
            body["pin"] = PIN
        resp = client.post(
            f"/{ns['ns']}/identities", headers={"X-Namespace-Secret": ns["secret"]}, json=body
        )
        ident = resp.json()
        cfg.add_mailbox(id=ident["id"], secret=ident["secret"], display_name=name)
        ids[name] = ident["id"]
    cfg.save()
    return cfg, ids


def _versions(client, cfg):
    rows = client.get(f"/{cfg.ns}/rekeys", headers={"X-Namespace-Secret": cfg.secret}).json()
    return {r["identity_id"]: len(r["versions"]) for r in rows}


def _local_secrets(cfg):
    return {i: m.secret for i, m in NamespaceConfig.load(cfg.ns).mailboxes.items()}


@pytest.mark.parametrize("dry_run", [False, True])
def test_rekey_all_aborts_before_rotating_when_an_invite_needs_a_missing_pin(
    server, capsys, tmp_path, dry_run
):
    cfg, ids = _namespace(server, "Twin", ["alice", "bob", "carol"], pins={"alice"})
    before = _local_secrets(cfg)
    with pytest.raises(SystemExit) as e:
        cli.rekey_all_cmd(cfg.ns, dry_run=dry_run, invite_dir=str(tmp_path / "inv"))
    assert e.value.code == 1
    err = capsys.readouterr().err
    assert "nothing was rotated" in err
    assert ids["bob"] in err and ids["carol"] in err and ids["alice"] not in err
    assert set(_versions(server, cfg).values()) == {1}
    assert _local_secrets(cfg) == before
    assert not (tmp_path / "inv").exists()


def test_rekey_all_runs_when_every_pinless_identity_is_mapped_or_excluded(
    server, capsys, monkeypatch, tmp_path
):
    cfg, ids = _namespace(server, "Twin", ["alice", "bob", "carol"], pins={"alice"})
    cmap = tmp_path / "map.json"
    cmap.write_text(f'{{"{ids["carol"]}": {{"credential": "cred-carol", "field": "secret"}}}}')
    _store(monkeypatch, tmp_path)
    cli.rekey_all_cmd(
        cfg.ns,
        exclude=[ids["bob"]],
        credential_map=str(cmap),
        invite_dir=str(tmp_path / "inv"),
    )
    assert "2/2 rekeyed" in capsys.readouterr().out
    assert _versions(server, cfg) == {ids["alice"]: 2, ids["bob"]: 1, ids["carol"]: 2}
    assert len(list((tmp_path / "inv").iterdir())) == 1  # alice's recovery invite


def test_rekey_all_no_invite_skips_the_pin_check(server, capsys):
    cfg, ids = _namespace(server, "Twin", ["alice", "bob"])
    cli.rekey_all_cmd(cfg.ns, invite=False)
    assert set(_versions(server, cfg).values()) == {2}


def test_rekey_all_mid_run_failure_lists_rotated_and_not_rotated(server, capsys):
    cfg, ids = _namespace(server, "Twin", ["alice", "bob", "carol"])
    before = _local_secrets(cfg)
    order = [
        i["id"]
        for i in server.get(
            f"/{cfg.ns}/identities", headers={"X-Namespace-Secret": cfg.secret}
        ).json()
    ]
    server.fail[f"/identities/{order[1]}/rekey"] = True
    with pytest.raises(SystemExit) as e:
        cli.rekey_all_cmd(cfg.ns, invite=False)
    assert e.value.code == 1
    err = capsys.readouterr().err
    assert f"ABORTED at {order[1]}: 1/3 rotated" in err
    assert f"rotated      {order[0]}  new secret in {cfg.get_path()}" in err
    assert f"NOT rotated  {order[1]}" in err and f"NOT rotated  {order[2]}" in err
    after = _local_secrets(cfg)
    assert [after[i] != before[i] for i in order] == [True, False, False]
    assert [_versions(server, cfg)[i] for i in order] == [2, 1, 1]


def test_rekey_namespace_by_display_name_or_id_prefix(server, capsys):
    cfg, _ = _namespace(server, "Twin", ["alice"])
    _namespace(server, "Other", ["bob"])
    for arg in ("twin", "Twin", cfg.ns[:6], cfg.ns):
        cli.rekey_status_cmd(arg)
        assert capsys.readouterr().out.endswith("1 identities\n")
        assert cli._rekey_ns_config(arg).ns == cfg.ns


def test_rekey_namespace_ambiguous_or_unknown_lists_candidates(server, capsys):
    a, _ = _namespace(server, "Twin", ["alice"])
    b, _ = _namespace(server, "twin", ["bob"])
    with pytest.raises(SystemExit):
        cli.rekey_status_cmd("twin")
    err = capsys.readouterr().err
    assert "ambiguous" in err and f"{a.ns}  Twin" in err and f"{b.ns}  twin" in err
    with pytest.raises(SystemExit):
        cli.rekey_status_cmd("nope")
    err = capsys.readouterr().err
    assert "no local namespace matches 'nope'" in err and a.ns in err and b.ns in err


def _store(monkeypatch, tmp_path, *, bad=None, answer=None, put_exit=0):
    """A stand-in store. ``answer`` (a response or an exception) replaces the entry ``bad``."""

    def get(url, *, timeout=None):
        if answer is not None and url.endswith(f"/{bad}"):
            if isinstance(answer, Exception):
                raise answer
            return answer
        return cli.httpx.Response(
            200, json={"ok": True, "data": {"secret": "old", "room_id": "r1"}}
        )

    fake = tmp_path / "credstore"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "fields = json.load(os.fdopen(int(sys.argv[sys.argv.index('--fields-fd') + 1])))\n"
        f"if {put_exit}: sys.exit('credstored is sealed')\n"
        f"json.dump([sys.argv[1:4], fields], open({str(tmp_path / 'put.json')!r}, 'w'))\n"
    )
    fake.chmod(0o755)
    monkeypatch.setattr(cli.httpx, "get", get)
    monkeypatch.setattr(cli, "CREDSTORE_BIN", str(fake))


def _map(tmp_path, ids):
    path = tmp_path / "map.json"
    path.write_text(
        json.dumps({i: {"credential": f"cred-{n}", "field": "secret"} for n, i in ids.items()})
    )
    return str(path)


def test_rekey_identity_exits_nonzero_when_the_store_update_fails(
    server, capsys, monkeypatch, tmp_path
):
    cfg, ids = _namespace(server, "Twin", ["alice"])
    old = _local_secrets(cfg)[ids["alice"]]
    _store(monkeypatch, tmp_path, put_exit=1)
    cmap = _map(tmp_path, ids)
    with pytest.raises(SystemExit) as e:
        cli.rekey_identity_cmd("twin", ids["alice"], credential_map=cmap)
    assert e.value.code == 1
    out, err = capsys.readouterr()
    new = _local_secrets(cfg)[ids["alice"]]
    assert new != old and _versions(server, cfg)[ids["alice"]] == 2
    assert "credential cred-alice.secret: FAILED" in out
    assert "credstore put cred-alice: exit 1: credstored is sealed" in err
    assert f"deadrop rekey identity {cfg.ns} {ids['alice']} --credential-map {cmap}" in err
    assert f"deadrop rekey invite {cfg.ns} {ids['alice']}" in err
    assert new not in out + err and old not in out + err


def test_rekey_all_stops_at_the_first_store_failure(server, capsys, monkeypatch, tmp_path):
    cfg, ids = _namespace(server, "Twin", ["alice", "bob", "carol"])
    before = _local_secrets(cfg)
    order = [
        i["id"]
        for i in server.get(
            f"/{cfg.ns}/identities", headers={"X-Namespace-Secret": cfg.secret}
        ).json()
    ]
    _store(monkeypatch, tmp_path, put_exit=1)
    with pytest.raises(SystemExit) as e:
        cli.rekey_all_cmd(cfg.ns, credential_map=_map(tmp_path, ids))
    assert e.value.code == 1
    out, err = capsys.readouterr()
    assert ": exit 1: credstored is sealed" in err
    assert f"ABORTED at {order[0]}: 1/3 rotated" in err
    assert f"rotated      {order[0]}" in err and "(fix-forward did not finish)" in err
    assert f"NOT rotated  {order[1]}" in err and f"NOT rotated  {order[2]}" in err
    assert [_versions(server, cfg)[i] for i in order] == [2, 1, 1]
    for secret in [*before.values(), *_local_secrets(cfg).values()]:
        assert secret not in out + err


def _entry(**fields):
    return cli.httpx.Response(200, json={"ok": True, "data": fields})


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize(
    "answer, message",
    [
        (cli.httpx.ConnectError("refused"), "unreachable (ConnectError)"),
        (cli.httpx.Response(423), "returned 423 for cred-bob"),
        (cli.httpx.Response(404), "returned 404 for cred-bob"),
        (cli.httpx.Response(200, json={"ok": False}), "without data for cred-bob"),
        (cli.httpx.Response(200, text="not json"), "without data for cred-bob"),
        (_entry(other="fake-value"), "cred-bob has no field secret"),
        (_entry(secret="fake-value", big="x" * 3000), "cred-bob is too long"),
        (_entry(secret="fake-value", big="x" * 70000), "cred-bob is too long"),
    ],
)
def test_rekey_rotates_nothing_when_a_mapped_entry_cannot_be_updated(
    server, capsys, monkeypatch, tmp_path, answer, message, dry_run
):
    cfg, ids = _namespace(server, "Twin", ["alice", "bob"])
    before = _local_secrets(cfg)
    _store(monkeypatch, tmp_path, bad="cred-bob", answer=answer)
    cmap = _map(tmp_path, ids)
    for call in (
        lambda: cli.rekey_all_cmd(cfg.ns, credential_map=cmap, dry_run=dry_run),
        lambda: cli.rekey_identity_cmd(cfg.ns, ids["bob"], credential_map=cmap, dry_run=dry_run),
    ):
        with pytest.raises(SystemExit) as e:
            call()
        assert e.value.code == 1
        out, err = capsys.readouterr()
        assert "nothing was rotated" in err and message in err
        assert "fake-value" not in out + err
    assert _local_secrets(cfg) == before
    assert _versions(server, cfg) == {ids["alice"]: 1, ids["bob"]: 1}


def test_rekey_rotates_nothing_without_the_credstore_binary(server, capsys, monkeypatch, tmp_path):
    cfg, ids = _namespace(server, "Twin", ["alice"])
    _store(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, "CREDSTORE_BIN", str(tmp_path / "absent"))
    with pytest.raises(SystemExit):
        cli.rekey_identity_cmd(cfg.ns, ids["alice"], credential_map=_map(tmp_path, ids))
    assert "run this on the credential store's host" in capsys.readouterr().err
    assert _versions(server, cfg) == {ids["alice"]: 1}


def test_rekey_replaces_the_entry_and_keeps_its_other_fields(server, capsys, monkeypatch, tmp_path):
    cfg, ids = _namespace(server, "Twin", ["alice"])
    _store(monkeypatch, tmp_path)
    cli.rekey_identity_cmd(cfg.ns, ids["alice"], credential_map=_map(tmp_path, ids))
    new = _local_secrets(cfg)[ids["alice"]]
    argv, fields = json.loads((tmp_path / "put.json").read_text())
    assert argv == ["put", "cred-alice", "--replace"]
    assert fields == {"secret": new, "room_id": "r1"}
    out, err = capsys.readouterr()
    assert "cred-alice.secret: updated" in out and new not in out + err
