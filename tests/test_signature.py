"""Unit tests of the image signature with a real signature of a public image and the public Sigstore root keys."""
from __future__ import annotations

import base64
import json
import socket
from pathlib import Path

import pytest

from fakes import DATA, FakeDockerEngine, caller, write_grants
from maya_peercred_rpc import Caller, GrantsLocation, HostPathGuard, ImageTrust, NotGranted
from maya_peercred_rpc._docker import DockerState
from maya_peercred_rpc._grants import SIGNATURE_FILE, GrantsLoader
from maya_peercred_rpc._signature import SignedImage, signs

NAME = "opsd"
REPOSITORY = "goreleaser/goreleaser"
DIGEST = "c489b310547c51db587a9dee3650d5129b5a63ba10c11d61b96ec30e7d1b96e6"
IMAGE = f"sha256:{DIGEST}"
SIGNATURE = (DATA / SIGNATURE_FILE).read_bytes()


def trust(account: str = "goreleaser", workflow: str = ".github/workflows/release.yml") -> ImageTrust:
    return ImageTrust(frozenset({account}), str(DATA / "trusted_root.json"), workflow)


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("the check uses the network")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def test_valid_signature() -> None:
    SignedImage(trust()).check(IMAGE, REPOSITORY, lambda: SIGNATURE)


def test_valid_result_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    image = SignedImage(trust())
    image.check(IMAGE, REPOSITORY, lambda: SIGNATURE)
    monkeypatch.setattr(SignedImage, "_verify", lambda *args: pytest.fail("verified again"))
    image.check(IMAGE, REPOSITORY, lambda: SIGNATURE)


@pytest.mark.parametrize("image_id, repository, account, workflow, reason", [
    ("sha256:" + "1" * 64, REPOSITORY, "goreleaser", ".github/workflows/release.yml", "another image"),
    ("", REPOSITORY, "goreleaser", ".github/workflows/release.yml", "no digest"),
    (IMAGE, None, "goreleaser", ".github/workflows/release.yml", "no image repository"),
    (IMAGE, "goreleaser/other", "goreleaser", ".github/workflows/release.yml", "not valid"),
    (IMAGE, REPOSITORY, "example", ".github/workflows/release.yml", "trusted account"),
    (IMAGE, "../goreleaser", "goreleaser", ".github/workflows/release.yml", "trusted account"),
    (IMAGE, REPOSITORY, "goreleaser", ".github/workflows/other.yml", "release workflow"),
])
def test_refusals(image_id: str, repository: str | None, account: str, workflow: str, reason: str) -> None:
    with pytest.raises(NotGranted) as caught:
        SignedImage(trust(account, workflow)).check(image_id, repository, lambda: SIGNATURE)
    assert reason in caught.value.detail


def test_changed_statement_is_refused() -> None:
    bundle = json.loads(SIGNATURE)
    statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
    statement["subject"][0]["digest"]["sha256"] = "1" * 64
    bundle["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    with pytest.raises(NotGranted, match="not valid"):
        SignedImage(trust()).check("sha256:" + "1" * 64, REPOSITORY, lambda: json.dumps(bundle).encode())


@pytest.mark.parametrize("data", [None, b"", b"{}", b"no json", b"\xff"])
def test_missing_or_broken_file_is_refused(data: bytes | None) -> None:
    with pytest.raises(NotGranted):
        SignedImage(trust()).check(IMAGE, REPOSITORY, lambda: data)


def test_statement_names_the_image() -> None:
    def payload(name: str) -> bytes:
        return json.dumps({"subject": [{"name": name, "digest": {"sha256": DIGEST}}]}).encode()
    assert signs(payload("ghcr.io/a/b"), "ghcr.io/a/b", DIGEST)
    assert signs(payload("ghcr.io/a/b:1.0.0"), "ghcr.io/a/b", DIGEST)
    assert not signs(payload("ghcr.io/a/bc"), "ghcr.io/a/b", DIGEST)
    assert not signs(payload("ghcr.io/a/b/c"), "ghcr.io/a/b", DIGEST)
    assert not signs(b"[]", "ghcr.io/a/b", DIGEST)


def signed_caller(folder: Path) -> Caller:
    base = caller(str(folder))
    return Caller(base.container_id, IMAGE, base.deploy_folder, base.service, base.project, base.uid, base.gid)


def load(folder: Path, root: Path) -> None:
    paths = HostPathGuard(DockerState(FakeDockerEngine()).mounts)
    GrantsLoader(NAME, GrantsLocation(str(root)), {}, paths, 1048576, SignedImage(trust())).load(signed_caller(folder))


def test_loader_reads_the_signature_of_the_grants_folder(tmp_path: Path) -> None:
    folder = tmp_path / "deploy"
    write_grants(folder, NAME, f"image.repository: {REPOSITORY}\n")
    with pytest.raises(NotGranted, match="no signature file"):
        load(folder, tmp_path)
    (folder / SIGNATURE_FILE).write_bytes(SIGNATURE)
    (folder / SIGNATURE_FILE).chmod(0o644)
    load(folder, tmp_path)
    write_grants(folder, NAME, f"image.repository: {REPOSITORY}\n", "image.repository: goreleaser/other\n")
    with pytest.raises(NotGranted, match="different values"):
        load(folder, tmp_path)
    write_grants(folder, NAME, "image.repository: [a]\n", "")
    with pytest.raises(NotGranted, match="takes the text"):
        load(folder, tmp_path)


@pytest.mark.parametrize("accounts, root_keys", [(frozenset(), "/k"), (frozenset({"a/b"}), "/k"),
                                                 (frozenset({"a"}), "relative")])
def test_trust_is_checked(accounts: frozenset[str], root_keys: str) -> None:
    with pytest.raises(ValueError):
        ImageTrust(accounts, root_keys)
