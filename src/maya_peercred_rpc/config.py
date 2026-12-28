"""The configuration of a server. The daemon gives each value that depends on the host."""
from __future__ import annotations

import re
import string
from dataclasses import dataclass, field

from maya_peercred_rpc.interfaces import AuditSink
from maya_peercred_rpc.paths import is_clean_absolute

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
ACCOUNT = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
FOLDER_FIELDS = frozenset({"deploy_root", "deploy_folder", "project", "service"})


@dataclass(frozen=True)
class Limits:
    """The limits of the server."""

    request_size_max: int = 65536           # bytes: the largest request line
    connections_max: int = 64               # connections at the same time; more are closed at once
    caller_connections_max: int = 16        # connections of one caller container at the same time; more are refused
    idle_timeout_s: float = 60.0            # s: a connection must send each complete request line in this time
    grants_file_size_max: int = 1048576     # bytes: a larger grants file is refused

    def __post_init__(self) -> None:
        values = (self.request_size_max, self.connections_max, self.caller_connections_max, self.grants_file_size_max)
        if min(values) <= 0 or self.idle_timeout_s <= 0:
            raise ValueError("each limit must be positive")


@dataclass(frozen=True)
class GrantsLocation:
    """The place of the grants files of a caller.

    `folder` is a pattern with the fields {deploy_root}, {deploy_folder}, {project} and {service}. The values come
    from the compose labels of the caller container. The folder must be inside `deploy_root`. The folder holds
    `<server name>-grants.yaml` and `<server name>-grants.override.yaml`.
    """

    deploy_root: str
    folder: str = "{deploy_folder}"

    def __post_init__(self) -> None:
        if not is_clean_absolute(self.deploy_root):
            raise ValueError("deploy_root must be an absolute normalized path")
        for _, name, spec, conversion in string.Formatter().parse(self.folder):
            if name is not None and (name not in FOLDER_FIELDS or spec or conversion):
                raise ValueError(f"the grants folder pattern has an unknown field {name!r}")


@dataclass(frozen=True)
class ImageTrust:
    """The images that the server accepts as the image of a caller.

    A GitHub Actions workflow of a repository signs each image. The grants files of a caller name the repository with
    the key `image.repository`. The grants folder holds the signature in the file `image-signature.json`.
    `accounts`: the GitHub accounts that can own the repository.
    `root_keys`: the file with the Sigstore root keys (trusted_root.json).
    `workflow`: the path of the workflow in the repository. It must run for a tag.
    `registry`: the name of a signed image is `<registry>/<repository>`.
    """

    accounts: frozenset[str]
    root_keys: str
    workflow: str = ".github/workflows/release-image.yml"
    registry: str = "ghcr.io"

    def __post_init__(self) -> None:
        if not self.accounts or not all(ACCOUNT.fullmatch(account) for account in self.accounts):
            raise ValueError("accounts must name one GitHub account or more")
        if not is_clean_absolute(self.root_keys):
            raise ValueError("root_keys must be an absolute normalized path")


@dataclass(frozen=True)
class ServerConfig:
    """The configuration of a server.

    `name` is the daemon name: in the audit lines and in the names of the grants files.
    `image_trust`: the server refuses a caller whose image has no valid signature.
    `socket_path` None takes the socket of systemd socket activation. A path makes and binds a new socket.
    `refused_labels`: the server refuses a caller container with one of these labels.
    `audit` None writes the audit lines to stdout.
    """

    name: str
    grants: GrantsLocation
    image_trust: ImageTrust
    socket_path: str | None = None
    limits: Limits = field(default_factory=Limits)
    refused_labels: frozenset[str] = frozenset()
    audit: AuditSink | None = None
    docker_url: str = "unix:///run/docker.sock"
    docker_timeout_s: int = 60               # s: the timeout of a Docker Engine API call
    events_retry_s: float = 5.0              # s: the wait before the Docker events stream opens again

    def __post_init__(self) -> None:
        if not NAME.fullmatch(self.name):
            raise ValueError(f"the server name {self.name!r} is not valid: use letters, digits, '.', '_', '-'")
