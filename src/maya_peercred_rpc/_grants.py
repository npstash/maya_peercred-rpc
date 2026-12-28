"""Grants loader: find, check and read the grants files of a caller."""
from __future__ import annotations

import os
import posixpath
import re
from collections.abc import Mapping

import yaml

from maya_peercred_rpc._signature import ImageCheck
from maya_peercred_rpc.config import GrantsLocation
from maya_peercred_rpc.errors import InvalidGrant, NotGranted
from maya_peercred_rpc.methods import GrantForm, Method
from maya_peercred_rpc.paths import PathGuard, PathKind, check_stat, covers, is_clean_absolute
from maya_peercred_rpc.values import Caller, GrantEntry, Grants

FIELD_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")   # a compose project or service name: one path part


REPOSITORY_KEY = "image.repository"        # not a method: the GitHub repository that signs the image of the caller
SIGNATURE_FILE = "image-signature.json"


def read_checked(path: str, owner: int, size_max: int) -> bytes | None:
    """The content of a file of the grants folder, None if it does not exist, or NotGranted.

    The checks of the path guard run again on the open file: the file cannot change between the check and the read.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise NotGranted(f"{path} cannot be read: {exc.strerror}") from None
    with os.fdopen(fd, "rb") as file:
        check_stat(path, os.fstat(fd), PathKind.FILE, owner)
        data = file.read(size_max + 1)
    if len(data) > size_max:
        raise NotGranted(f"{path} is too large")
    return data


def parse_grants(document: object, methods: Mapping[str, Method], flags: set[str],
                 entries: dict[str, list[GrantEntry]]) -> str | None:
    """Add the grants of one document to `flags` and `entries`. An unknown method makes the file invalid.

    The result is the repository of the image, or None if the document does not name it.
    """
    repository: str | None = None
    if document is None:
        return None
    if not isinstance(document, dict):
        raise InvalidGrant("a grants file must be a mapping")
    for name, value in document.items():
        if name == REPOSITORY_KEY:
            if not isinstance(value, str) or not value:
                raise InvalidGrant(f"{REPOSITORY_KEY} takes the text <account>/<repository>")
            repository = value
            continue
        method = methods.get(name) if isinstance(name, str) else None
        if method is None:
            raise InvalidGrant(f"unknown method {name!r}")
        if method.grant_form is GrantForm.FLAG:
            if value != {}:
                raise InvalidGrant(f"{name} takes {{}}")
            flags.add(str(name))
            continue
        if not isinstance(value, list):
            raise InvalidGrant(f"{name} takes a list of entries")
        for item in value:
            if not isinstance(item, dict) or not all(isinstance(k, str) for k in item):
                raise InvalidGrant(f"an entry of {name} must be a mapping")
            entry: GrantEntry = {str(k): v for k, v in item.items()}
            method.check_grant(entry)
            entries.setdefault(str(name), []).append(entry)
    return repository


def grants_folder(location: GrantsLocation, caller: Caller) -> str:
    """The grants folder of a caller, or NotGranted."""
    values = {"deploy_root": location.deploy_root, "deploy_folder": caller.deploy_folder,
              "project": caller.project, "service": caller.service}
    for name in ("project", "service"):
        if f"{{{name}}}" in location.folder and not FIELD_VALUE.fullmatch(values[name]):
            raise NotGranted(f"the {name} of the caller cannot give a grants folder")
    if not is_clean_absolute(caller.deploy_folder):
        raise NotGranted("the deploy folder of the caller is not an absolute normalized path")
    folder = location.folder.format_map(values)
    if not is_clean_absolute(folder):
        raise NotGranted("the grants folder is not an absolute normalized path")
    if not covers(location.deploy_root, folder):
        raise NotGranted("the grants folder is not inside the deploy root")
    return folder


class GrantsLoader:
    def __init__(self, daemon: str, location: GrantsLocation, methods: Mapping[str, Method], paths: PathGuard,
                 size_max: int, image: ImageCheck) -> None:
        self._daemon = daemon
        self._location = location
        self._methods = dict(methods)
        self._paths = paths
        self._size_max = size_max
        self._image = image

    def files(self, folder: str) -> list[str]:
        return [posixpath.join(folder, f"{self._daemon}-grants.yaml"),
                posixpath.join(folder, f"{self._daemon}-grants.override.yaml")]

    def load(self, caller: Caller) -> Grants:
        """The grants of `caller`, or NotGranted. A changed file takes effect at the next call.

        The image of the caller must have a valid signature of the repository that the grants files name.
        """
        folder = grants_folder(self._location, caller)
        owner = self._paths.check(folder, kind=PathKind.FOLDER).owner
        flags: set[str] = set()
        entries: dict[str, list[GrantEntry]] = {}
        repositories: set[str] = set()
        for path in self.files(folder):
            data = self._read(path, owner)
            if data is None:
                continue
            try:
                repository = parse_grants(yaml.safe_load(data), self._methods, flags, entries)
            except (yaml.YAMLError, InvalidGrant, UnicodeDecodeError) as exc:
                raise NotGranted(f"{posixpath.basename(path)} is not valid: {exc}") from None
            if repository is not None:
                repositories.add(repository)
        if len(repositories) > 1:
            raise NotGranted(f"the grants files name different values of {REPOSITORY_KEY}")
        self._image.check(caller.image_id, next(iter(repositories), None),
                          lambda: self._read(posixpath.join(folder, SIGNATURE_FILE), owner))
        return Grants(frozenset(flags), {k: tuple(v) for k, v in entries.items()})

    def _read(self, path: str, owner: int) -> bytes | None:
        """The content of a file of the grants folder, None if it does not exist, or NotGranted."""
        if not self._paths.check(path, kind=PathKind.FILE, owner=owner, missing_ok=True).exists:
            return None
        return read_checked(path, owner, self._size_max)
