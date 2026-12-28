"""The signature of the image of a caller.

A GitHub Actions workflow signs the name and the digest of an image. The Docker Engine gives the same digest as the
image ID of the container. The check needs no network: the signature file and the root keys hold all data.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable
from pathlib import Path

from cryptography import x509
from sigstore.errors import Error as SigstoreError
from sigstore.errors import VerificationError
from sigstore.models import Bundle, TrustedRoot
from sigstore.verify import Verifier, policy

from maya_peercred_rpc.config import ImageTrust
from maya_peercred_rpc.errors import NotGranted

GITHUB = "https://github.com"
ISSUER = "https://token.actions.githubusercontent.com"
STATEMENT_TYPE = "application/vnd.in-toto+json"
REPOSITORY = re.compile(r"([A-Za-z0-9-]+)/([A-Za-z0-9_-][A-Za-z0-9._-]*)")
IMAGE_ID = re.compile(r"sha256:([0-9a-f]{64})")
TAG = r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?"
CACHE_MAX = 64      # signatures: the oldest result goes first

ReadSignature = Callable[[], bytes | None]


class ImageCheck(ABC):
    @abstractmethod
    def check(self, image_id: str, repository: str | None, signature: ReadSignature) -> None:
        """Raise NotGranted if the image is not from `repository`. `signature` reads the signature file."""


class AnyImage(ImageCheck):
    """For the tests of a daemon: each image is valid."""

    def check(self, image_id: str, repository: str | None, signature: ReadSignature) -> None:
        return None


class TagWorkflow:
    """The certificate policy: the signer is the workflow of the repository, started for a tag."""

    def __init__(self, repository: str, workflow: str) -> None:
        self._prefix = f"{GITHUB}/{repository}/{workflow}@refs/tags/"

    def verify(self, cert: x509.Certificate) -> None:
        try:
            names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound:
            raise VerificationError("the certificate names no workflow") from None
        found = names.get_values_for_type(x509.UniformResourceIdentifier)
        if len(found) != 1 or not found[0].startswith(self._prefix):
            raise VerificationError("the signer is not the release workflow of the repository")


def signs(payload: bytes, name: str, digest: str) -> bool:
    """True if the signed statement has the image `name` with the SHA-256 `digest`. The name can have a tag."""
    document: object = json.loads(payload)
    subjects = document.get("subject") if isinstance(document, dict) else None
    if not isinstance(subjects, list):
        return False
    return any(isinstance(s, dict) and isinstance(s.get("name"), str)
               and re.fullmatch(re.escape(name) + TAG, s["name"]) is not None and isinstance(s.get("digest"), dict)
               and s["digest"].get("sha256") == digest for s in subjects)


class SignedImage(ImageCheck):
    """The check in production. It keeps the valid results: a signature of an image does not change."""

    def __init__(self, trust: ImageTrust) -> None:
        self._trust = trust
        self._verifier = Verifier(trusted_root=TrustedRoot.from_file(str(Path(trust.root_keys))))
        self._lock = threading.Lock()
        self._valid: dict[tuple[str, str, str], None] = {}

    def check(self, image_id: str, repository: str | None, signature: ReadSignature) -> None:
        if repository is None:
            raise NotGranted("the grants files name no image repository")
        match = REPOSITORY.fullmatch(repository)
        if match is None or match.group(1) not in self._trust.accounts:
            raise NotGranted("the image repository is not of a trusted account")
        image = IMAGE_ID.fullmatch(image_id)
        if image is None:
            raise NotGranted("the image of the caller has no digest")
        data = signature()
        if data is None:
            raise NotGranted("the image of the caller has no signature file")
        key = (image_id, repository, hashlib.sha256(data).hexdigest())
        with self._lock:
            if key in self._valid:
                return
            self._verify(data, repository, image.group(1))
            if len(self._valid) >= CACHE_MAX:
                self._valid.pop(next(iter(self._valid)))
            self._valid[key] = None

    def _verify(self, data: bytes, repository: str, digest: str) -> None:
        signer = policy.AllOf([policy.OIDCIssuer(ISSUER), policy.GitHubWorkflowRepository(repository),
                               TagWorkflow(repository, self._trust.workflow)])
        try:
            kind, payload = self._verifier.verify_dsse(Bundle.from_json(data), signer)
            valid = kind == STATEMENT_TYPE and signs(payload, f"{self._trust.registry}/{repository}".lower(), digest)
        except (SigstoreError, ValueError) as exc:
            raise NotGranted(f"the signature of the image is not valid: {exc}") from None
        if not valid:
            raise NotGranted("the signature is for another image")
