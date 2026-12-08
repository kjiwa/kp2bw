"""Check a Bitwarden JSON export against the raw KeePass database."""

from dataclasses import dataclass
from typing import TypedDict

from pykeepass import PyKeePass


class ExportField(TypedDict, total=False):
    name: str | None
    value: str | None
    type: int


class ExportUri(TypedDict, total=False):
    uri: str | None
    match: int | None


class ExportPasskey(TypedDict, total=False):
    credentialId: str
    keyValue: str
    rpId: str
    userHandle: str


class ExportHistory(TypedDict, total=False):
    password: str


class ExportLogin(TypedDict, total=False):
    username: str | None
    password: str | None
    totp: str | None
    uris: list[ExportUri] | None
    fido2Credentials: list[ExportPasskey] | None


class ExportAttachment(TypedDict, total=False):
    id: str


class ExportItem(TypedDict, total=False):
    type: int
    name: str
    notes: str | None
    folderId: str | None
    fields: list[ExportField] | None
    login: ExportLogin | None
    passwordHistory: list[ExportHistory] | None
    attachments: list[ExportAttachment] | None


class ExportFolder(TypedDict, total=False):
    id: str | None
    name: str


class Export(TypedDict, total=False):
    encrypted: bool
    folders: list[ExportFolder]
    items: list[ExportItem]


@dataclass(frozen=True)
class Mismatch:
    entry_id: str
    check: str
    reason: str


def verify(kp: PyKeePass, export: Export) -> list[Mismatch]:
    return []


def format_verify(
    kp: PyKeePass, export: Export, mismatches: list[Mismatch], width: int
) -> str:
    return ""
