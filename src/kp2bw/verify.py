"""Check a Bitwarden JSON export against the raw KeePass database.

Loss-oriented: each KeePass value must survive in one of its accepted forms.
No conversion code is imported, since a shared rule could not catch its bugs.
"""

import base64
import hashlib
import json
import re
import textwrap
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TypedDict, cast
from urllib.parse import parse_qsl, quote, urlsplit

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from pykeepass import Entry, Group, PyKeePass

from .exceptions import ConversionError

ID_FIELD = "KP2BW_ID"
META_FIELD = "KP2BW_META"
FILE_PREFIX = "KP2BW_FILE_"
SOURCE_PREFIX = "KeePass:"
RESERVED_FIELDS = frozenset({ID_FIELD, META_FIELD, "KP2BW_SYNC", "KP2BW_HISTORY"})
STANDARD_KEYS = frozenset({
    "Title",
    "UserName",
    "Password",
    "URL",
    "Tags",
    "IconID",
    "Times",
    "History",
    "Notes",
    "otp",
})
PASSKEY_PREFIX = "KPEX_PASSKEY_"
URL_KEY = re.compile(r"(?:KP2A_URL|URL)(_\d+)?")
APP_KEY = re.compile(r"AndroidApp(_?\d+)?")
ALIAS_REF = re.compile(r"\{REF:[UP]@I:([0-9A-Fa-f-]{32,36})\}")
LOGIN_TYPE = 1


def decode_base32(value: str) -> bytes:
    text = "".join(value.split()).replace("-", "").upper().rstrip("=")
    return base64.b32decode(text + "=" * (-len(text) % 8))


def decode_hex(value: str) -> bytes:
    return bytes.fromhex("".join(value.split()).replace("-", "").replace(":", ""))


def decode_base64(value: str) -> bytes:
    text = "".join(value.split())
    return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)


TIME_OTP_DECODERS: Mapping[str, Callable[[str], bytes]] = {
    "TimeOtp-Secret-Base32": decode_base32,
    "TimeOtp-Secret-Hex": decode_hex,
    "TimeOtp-Secret-Base64": decode_base64,
    "TimeOtp-Secret": str.encode,
}
HOTP_SECRETS = frozenset({
    "HmacOtp-Secret",
    "HmacOtp-Secret-Hex",
    "HmacOtp-Secret-Base32",
    "HmacOtp-Secret-Base64",
})
LEGACY_OTP_SECRETS = frozenset({"otpauth", "otpauth-secret", "TOTP Secret"})
OTP_SECRETS = (
    frozenset(TIME_OTP_DECODERS)
    | HOTP_SECRETS
    | LEGACY_OTP_SECRETS
    | {"TOTPSecret", "TOTP Seed"}
)
# Settings fields that login.totp absorbs together with their secret.
OTP_CONFIG: Mapping[str, tuple[str, ...]] = {
    **dict.fromkeys(
        TIME_OTP_DECODERS,
        ("TimeOtp-Length", "TimeOtp-Period", "TimeOtp-Algorithm"),
    ),
    "TOTPSecret": ("TOTPDigits", "TOTPPeriod"),
    "TOTP Seed": ("TOTP Settings",),
}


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


class ExportItem(TypedDict, total=False):
    type: int
    name: str
    notes: str | None
    folderId: str | None
    fields: list[ExportField] | None
    login: ExportLogin | None
    passwordHistory: list[ExportHistory] | None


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


@dataclass(frozen=True)
class Property:
    """A non-empty KeePass custom string and the field name it must keep."""

    key: str
    name: str
    value: str
    protected: bool


@dataclass(frozen=True)
class Source:
    entry: Entry
    username: str
    password: str
    properties: tuple[Property, ...]

    def unescaped(self) -> dict[str, str]:
        """Properties eligible for native Bitwarden slots, by name."""
        return {p.key: p.value for p in self.properties if p.name == p.key}


@dataclass(frozen=True)
class FileRecord:
    name_digest: str
    digest: str


@dataclass(frozen=True)
class Target:
    item: ExportItem
    folders: Mapping[str, str] | None
    files: tuple[FileRecord, ...]
    # URLs of every entry merged into this item, for checking an alias.
    shared_urls: frozenset[str] = frozenset()

    @property
    def login(self) -> ExportLogin:
        return self.item.get("login") or {}

    @property
    def fields(self) -> list[ExportField]:
        return self.item.get("fields") or []


type Check = Callable[[Source, Target], Iterator[str]]


def sha256(value: str | bytes) -> str:
    data = value.encode() if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


def show(name: str) -> str:
    """Render a source name as printable ASCII."""
    return name.encode("unicode_escape").decode("ascii")


def load_export(path: Path) -> Export:
    try:
        # Bytes, so a BOM selects the encoding: Windows PowerShell redirects as UTF-16.
        data: object = json.loads(path.read_bytes())
    except OSError, UnicodeError, json.JSONDecodeError:
        raise ConversionError("Could not read the export as JSON") from None
    if isinstance(data, dict):
        export = cast(dict[str, object], data)
        if export.get("encrypted"):
            raise ConversionError(
                "The export is encrypted; export again as unencrypted JSON"
            )
        items = export.get("items")
        if isinstance(items, list) and all(
            isinstance(item, dict) for item in cast(list[object], items)
        ):
            return cast(Export, cast(object, export))
    raise ConversionError("The file is not a Bitwarden JSON export")


def is_recycled(entry: Entry, recyclebin: Group | None) -> bool:
    group = entry.group
    while group is not None and recyclebin is not None:
        if group == recyclebin:
            return True
        group = group.parentgroup
    return False


def source_entries(kp: PyKeePass) -> list[Entry]:
    recyclebin = kp.recyclebin_group
    return [e for e in kp.entries or [] if not is_recycled(e, recyclebin)]


def read_properties(entry: Entry) -> tuple[Property, ...]:
    # Read the XML: PyKeePass accessors interpolate names into XPath and
    # collapse duplicate names.
    occurrences: dict[str, int] = {}
    properties: list[Property] = []
    for element in entry._element.findall("String"):
        key = element.findtext("Key")
        if key is None or key in STANDARD_KEYS:
            continue
        occurrence = occurrences[key] = occurrences.get(key, 0) + 1
        node = element.find("Value")
        if node is None or not node.text:
            continue
        escaped = (
            occurrence > 1
            or key in RESERVED_FIELDS
            or key.startswith((FILE_PREFIX, SOURCE_PREFIX))
        )
        properties.append(
            Property(
                key=key,
                name=f"{SOURCE_PREFIX}{quote(key, safe='')}:{occurrence}"
                if escaped
                else key,
                value=node.text,
                protected=node.get("Protected") == "True"
                or (key in OTP_SECRETS and (escaped or bool(node.text.strip())))
                or key.startswith(PASSKEY_PREFIX),
            )
        )
    return tuple(properties)


def dereference(kp: PyKeePass, value: str | None) -> str:
    try:
        return kp.deref(value) or ""
    except TypeError:  # the referenced field is empty
        return ""
    except ValueError, RecursionError:  # malformed or circular reference
        return value or ""


def read_source(kp: PyKeePass, entry: Entry) -> Source:
    return Source(
        entry,
        dereference(kp, entry.username),
        dereference(kp, entry.password),
        read_properties(entry),
    )


def items_by_entry_id(export: Export) -> dict[str, list[ExportItem]]:
    paired: dict[str, list[ExportItem]] = {}
    for item in export.get("items", []):
        for field in item.get("fields") or []:
            if field.get("name") == ID_FIELD:
                paired.setdefault(field.get("value") or "", []).append(item)
                break
    return paired


def file_records(item: ExportItem) -> tuple[FileRecord, ...]:
    """Attachment associations; the export does not list the files themselves."""
    records: list[FileRecord] = []
    for field in item.get("fields") or []:
        if not (field.get("name") or "").startswith(FILE_PREFIX):
            continue
        try:
            value: object = json.loads(field.get("value") or "")
        except json.JSONDecodeError:
            continue
        if not isinstance(value, dict):
            continue
        record = cast(dict[str, object], value)
        records.append(FileRecord(str(record.get("name")), str(record.get("sha256"))))
    return tuple(records)


def field_survives(prop: Property, source: Source, target: Target) -> bool:
    if any(
        field.get("name") == prop.name
        and field.get("value") == prop.value
        and (not prop.protected or field.get("type") == 1)
        for field in target.fields
    ):
        return True
    filename = f"{prop.name}.txt"
    # An original attachment of the same name pushes the offload to a suffixed one.
    renamed = any(a.filename == filename for a in source.entry.attachments)
    return any(
        record.digest == sha256(prop.value)
        and (renamed or record.name_digest == sha256(filename))
        for record in target.files
    )


def check_name(source: Source, target: Target) -> Iterator[str]:
    title = source.entry.title or "_untitled"
    group = source.entry.group
    path = [p for p in (group.path or [] if group else []) if p is not None]
    accepted = {title} | {
        " / ".join([*path[skip:], title]) for skip in range(len(path))
    }
    if target.item.get("name") not in accepted:
        yield "item name differs from the title"


def check_folder(source: Source, target: Target) -> Iterator[str]:
    if target.folders is None:
        return
    group = source.entry.group
    expected = "/".join(p for p in (group.path or [] if group else []) if p)
    if target.folders.get(target.item.get("folderId") or "", "") != expected:
        yield "folder differs from the group path"


def check_credentials(source: Source, target: Target) -> Iterator[str]:
    if (target.login.get("username") or "") != source.username:
        yield "username differs"
    if (target.login.get("password") or "") != source.password:
        yield "password differs"


def check_notes(source: Source, target: Target) -> Iterator[str]:
    notes = source.entry.notes or ""
    accepted = {notes}
    if source.entry.expired:
        accepted.add("[EXPIRED] " + notes)
    if (target.item.get("notes") or "") in accepted:
        return
    if not any(record.digest == sha256(notes) for record in target.files):
        yield "notes differ"


def url_survives(url: str, uris: list[ExportUri], plain: set[str]) -> bool:
    """Whether *url* is stored verbatim or in its KeePassXC syntax translation.

    A translation that equals a plain URL of the entry is deduplicated onto it,
    so it keeps that URL's match mode.
    """
    for uri in uris:
        value, match = uri.get("uri") or "", uri.get("match")
        if value == url:
            return True
        quoted = len(url) > 1 and url[0] == url[-1] == '"' and value == url[1:-1]
        if quoted and (match == 3 or value in plain):
            return True
        prefix = url.endswith("*") and value == url[:-1]
        if prefix and (match == 2 or value in plain):
            return True
        if match == 4 and "*" in url:
            try:
                if re.fullmatch(value, url):
                    return True
            except re.error:
                continue
    return False


def source_urls(source: Source) -> list[tuple[str, str]]:
    """The entry's non-blank web URLs as ``(key, url)``."""
    urls = [("URL", source.entry.url or "")] + [
        (key, value)
        for key, value in source.unescaped().items()
        if URL_KEY.fullmatch(key)
    ]
    return [(key, url.strip()) for key, url in urls if url.strip()]


def check_uris(source: Source, target: Target) -> Iterator[str]:
    properties = source.unescaped()
    uris = target.login.get("uris") or []
    urls = source_urls(source)
    plain = {url for _, url in urls} | target.shared_urls
    for key, url in urls:
        if not url_survives(url, uris, plain):
            yield f"{key} not preserved"
    stored = {uri.get("uri") for uri in uris}
    for key, value in properties.items():
        if not APP_KEY.fullmatch(key):
            continue
        for package in re.split(r"[\s,]+", value.strip()):
            expected = "androidapp://" + package.removeprefix("androidapp://")
            if package and expected not in stored:
                yield f"{key} not preserved"


type Totp = tuple[bytes, int, int, str]  # secret, digits, period, algorithm


def positive(value: str | None, default: int) -> int:
    text = (value or "").strip()
    return int(text) if text.isdecimal() and int(text) > 0 else default


def totp_of(
    secret: str,
    decoder: Callable[[str], bytes],
    digits: int = 6,
    period: int = 30,
    algorithm: str = "SHA1",
) -> Totp | None:
    try:
        raw = decoder(secret)
    except ValueError:
        return None
    return (raw, digits, period, algorithm) if raw else None


def parse_totp(value: str) -> Totp | None:
    """Read a bare Base32 secret, ``steam://`` or ``otpauth://`` value."""
    text = value.strip()
    if text.lower().startswith("steam://"):
        return totp_of(text[len("steam://") :], decode_base32, 5)
    if not text.lower().startswith("otpauth://"):
        return totp_of(text, decode_base32)
    query = {k.lower(): v for k, v in parse_qsl(urlsplit(text).query)}
    return totp_of(
        query.get("secret", ""),
        decode_base32,
        5 if query.get("encoder") == "steam" else positive(query.get("digits"), 6),
        positive(query.get("period"), 30),
        query.get("algorithm", "SHA1").upper(),
    )


def time_otp_totp(key: str, properties: Mapping[str, str]) -> Totp | None:
    name = properties.get("TimeOtp-Algorithm", "").strip().upper()
    algorithm = name.removeprefix("HMAC-").replace("-", "")
    return totp_of(
        properties[key],
        TIME_OTP_DECODERS[key],
        positive(properties.get("TimeOtp-Length"), 6),
        positive(properties.get("TimeOtp-Period"), 30),
        algorithm if algorithm in {"SHA256", "SHA512"} else "SHA1",
    )


def tray_totp(seed: str, settings: str) -> Totp | None:
    period, _, tail = settings.partition(";")
    digits = tail.partition(";")[0].strip()
    return totp_of(
        seed,
        decode_base32,
        5 if digits == "S" else positive(digits, 6),
        positive(period, 30),
    )


def source_totp(key: str, properties: Mapping[str, str]) -> Totp | None:
    """The codes an OTP secret field generates; ``None`` for HOTP or garbage."""
    if key in TIME_OTP_DECODERS:
        return time_otp_totp(key, properties)
    if key == "TOTPSecret":
        return totp_of(
            properties[key],
            decode_base32,
            positive(properties.get("TOTPDigits"), 6),
            positive(properties.get("TOTPPeriod"), 30),
        )
    if key == "TOTP Seed":
        return tray_totp(properties[key], properties.get("TOTP Settings", "30;6"))
    return parse_totp(properties[key]) if key in LEGACY_OTP_SECRETS else None


def check_totp(source: Source, target: Target) -> Iterator[str]:
    stored = target.login.get("totp") or ""
    codes = parse_totp(stored)
    otp = (source.entry.otp or "").strip()
    if otp and stored != otp and (codes is None or parse_totp(otp) != codes):
        yield "otp not preserved"
    properties = source.unescaped()
    for prop in source.properties:
        if prop.name not in OTP_SECRETS or not prop.value.strip():
            continue
        in_totp = codes is not None and source_totp(prop.name, properties) == codes
        if not in_totp and not field_survives(prop, source, target):
            yield f"{prop.name} not preserved"


def fields_owned_elsewhere(source: Source, target: Target) -> set[str]:
    """Names that the URI, TOTP and passkey checks account for."""
    owned: set[str] = set()
    for prop in source.properties:
        if prop.name != prop.key:
            continue
        if (
            URL_KEY.fullmatch(prop.key)
            or APP_KEY.fullmatch(prop.key)
            or prop.key.startswith(PASSKEY_PREFIX)
        ):
            owned.add(prop.name)
        elif prop.key in OTP_SECRETS and prop.value.strip():
            owned.add(prop.name)
            # A secret retained as a field must keep its settings beside it.
            if not field_survives(prop, source, target):
                owned.update(OTP_CONFIG.get(prop.key, ()))
    return owned


def check_fields(source: Source, target: Target) -> Iterator[str]:
    owned = fields_owned_elsewhere(source, target)
    for prop in source.properties:
        if prop.name not in owned and not field_survives(prop, source, target):
            yield f"{show(prop.name)} not preserved"


def passkey_key_value(pem: str) -> str | None:
    try:
        key = serialization.load_pem_private_key(pem.strip().encode(), password=None)
    except ValueError, TypeError, UnsupportedAlgorithm:
        return None
    der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return base64.urlsafe_b64encode(der).decode().rstrip("=")


def passkey_failure(properties: Mapping[str, str], target: Target) -> str | None:
    """Why no stored passkey matches the source attributes, if none does."""
    credential_id, pem, relying_party, user_handle = (
        properties.get(PASSKEY_PREFIX + suffix, "")
        for suffix in (
            "CREDENTIAL_ID",
            "PRIVATE_KEY_PEM",
            "RELYING_PARTY",
            "USER_HANDLE",
        )
    )
    key_value = passkey_key_value(pem)
    if not (credential_id and relying_party and user_handle and key_value):
        return "source passkey is incomplete or unreadable"
    if any(
        stored.get("credentialId") in {credential_id, "b64." + credential_id}
        and stored.get("rpId") == relying_party
        and stored.get("userHandle") == user_handle
        and stored.get("keyValue", "").rstrip("=") == key_value
        for stored in target.login.get("fido2Credentials") or []
    ):
        return None
    return "passkey not preserved"


def check_passkey(source: Source, target: Target) -> Iterator[str]:
    attributes = [
        prop
        for prop in source.properties
        if prop.name == prop.key and prop.key.startswith(PASSKEY_PREFIX)
    ]
    if not attributes:
        return
    failure = passkey_failure(source.unescaped(), target)
    if failure is None:
        return
    yield failure
    # Without a native passkey the attributes themselves must be kept.
    for prop in attributes:
        if not field_survives(prop, source, target):
            yield f"{show(prop.name)} not preserved"


def previous_passwords(source: Source) -> list[str]:
    """The five latest distinct passwords before the current one, newest first."""
    versions = sorted(
        source.entry.history,
        key=lambda v: v.mtime or datetime.min.replace(tzinfo=UTC),
    )
    seen = [source.password]
    for version in reversed(versions):
        if (password := version.password or "") not in seen:
            seen.append(password)
    return seen[1:6]


def check_history(source: Source, target: Target) -> Iterator[str]:
    stored = {r.get("password") for r in target.item.get("passwordHistory") or []}
    # An empty password occupies a slot but carries nothing to lose.
    missing = sum(
        1 for password in previous_passwords(source) if password not in stored | {""}
    )
    if missing:
        yield f"{missing} previous passwords not preserved"


def source_metadata(entry: Entry) -> dict[str, object]:
    metadata: dict[str, object] = {}
    if entry.expires and entry.expiry_time:
        metadata["expires"] = entry.expiry_time.isoformat()
    if entry.tags:
        metadata["tags"] = list(entry.tags)
    return metadata


def check_metadata(source: Source, target: Target) -> Iterator[str]:
    expected = source_metadata(source.entry)
    if not expected:
        return
    for field in target.fields:
        if field.get("name") == META_FIELD:
            try:
                if json.loads(field.get("value") or "") == expected:
                    return
            except json.JSONDecodeError:
                break
    offloaded = FileRecord(
        sha256(f"{META_FIELD}.txt"),
        sha256(json.dumps(expected, ensure_ascii=True, sort_keys=True)),
    )
    if offloaded not in target.files:
        yield "tags or expiry not preserved"


def check_attachments(source: Source, target: Target) -> Iterator[str]:
    stored = {record.digest for record in target.files}
    for attachment in source.entry.attachments:
        if sha256(attachment.data) not in stored:
            yield f"{show(attachment.filename or 'attachment')} not preserved"


CHECKS: tuple[tuple[str, Check], ...] = (
    ("name", check_name),
    ("folder", check_folder),
    ("credentials", check_credentials),
    ("notes", check_notes),
    ("uris", check_uris),
    ("totp", check_totp),
    ("fields", check_fields),
    ("passkey", check_passkey),
    ("history", check_history),
    ("metadata", check_metadata),
    ("attachments", check_attachments),
)
# What an alias merged into its referent's item still has to keep there.
ALIAS_CHECKS: tuple[tuple[str, Check], ...] = (
    ("credentials", check_credentials),
    ("uris", check_uris),
    ("totp", check_totp),
)


def check_pairing(
    entry_ids: list[str], items: Mapping[str, list[ExportItem]]
) -> Iterator[Mismatch]:
    sources = Counter(entry_ids)
    for entry_id, count in sources.items():
        if count > 1:
            reason = f"{count} KeePass entries share this UUID"
            yield Mismatch(entry_id, "pairing", reason)
    for entry_id, matches in items.items():
        if entry_id not in sources:
            reason = "item has no KeePass entry outside the Recycle Bin"
            yield Mismatch(show(entry_id), "pairing", reason)
        elif len(matches) > 1:
            reason = f"{len(matches)} items share this entry"
            yield Mismatch(entry_id, "pairing", reason)


def alias_targets(entry: Entry) -> set[str]:
    return {
        match[1].replace("-", "").upper()
        for value in (entry.username, entry.password)
        for match in ALIAS_REF.finditer(value or "")
    }


def mergeable_otp_keys(source: Source) -> set[str]:
    """The custom fields an alias can fold into its referent's ``login.totp``."""
    properties = source.unescaped()
    secrets = [key for key in properties if key in OTP_SECRETS]
    if (source.entry.otp or "").strip() or len(secrets) != 1:
        return set()
    [secret] = secrets
    if not properties[secret].strip() or source_totp(secret, properties) is None:
        return set()
    settings = OTP_CONFIG.get(secret, ())
    return {secret} | {key for key in settings if properties.get(key, "").strip()}


def is_mergeable_alias(source: Source) -> bool:
    """Whether everything the alias holds fits on its referent's item."""
    entry = source.entry
    mergeable = mergeable_otp_keys(source)
    return not (
        entry.notes or entry.attachments or entry.tags or entry.expires or entry.history
    ) and all(
        URL_KEY.fullmatch(p.name) or APP_KEY.fullmatch(p.name) or p.name in mergeable
        for p in source.properties
    )


def merged_into(
    entry_id: str,
    sources: Mapping[str, Source],
    items: Mapping[str, list[ExportItem]],
    seen: frozenset[str] = frozenset(),
) -> str | None:
    """Follow an unpaired alias, or a chain of them, to the one paired entry."""
    if entry_id in items:
        return entry_id
    source = sources.get(entry_id)
    if source is None or entry_id in seen or not is_mergeable_alias(source):
        return None
    ends = {
        merged_into(target, sources, items, seen | {entry_id})
        for target in alias_targets(source.entry)
    }
    return ends.pop() if len(ends) == 1 else None


def check_item(
    entry_id: str,
    source: Source,
    target: Target,
    checks: tuple[tuple[str, Check], ...],
) -> Iterator[Mismatch]:
    if target.item.get("type") != LOGIN_TYPE:
        yield Mismatch(entry_id, "type", "not a login item; not verified")
        return
    for name, check in checks:
        for reason in check(source, target):
            yield Mismatch(entry_id, name, reason)


def shared_urls(
    merged: Mapping[str, str | None], sources: Mapping[str, Source]
) -> dict[str, frozenset[str]]:
    """The URLs contributed to each paired item, by its entry id."""
    urls: dict[str, set[str]] = {}
    for entry_id, paired in merged.items():
        if paired is not None:
            found = (url for _, url in source_urls(sources[entry_id]))
            urls.setdefault(paired, set()).update(found)
    return {paired: frozenset(found) for paired, found in urls.items()}


def verify(kp: PyKeePass, export: Export) -> list[Mismatch]:
    entries = source_entries(kp)
    sources = {e.uuid.hex.upper(): read_source(kp, e) for e in entries}
    items = items_by_entry_id(export)
    folders = (
        {f.get("id") or "": f.get("name", "") for f in export["folders"]}
        if "folders" in export
        else None
    )
    merged = {entry_id: merged_into(entry_id, sources, items) for entry_id in sources}
    urls = shared_urls(merged, sources)

    mismatches = list(check_pairing([e.uuid.hex.upper() for e in entries], items))
    for entry_id, source in sources.items():
        paired = merged[entry_id]
        if paired is None:
            mismatches.append(Mismatch(entry_id, "pairing", "no item"))
        elif len(items[paired]) == 1:
            item = items[paired][0]
            alias = paired != entry_id
            target = Target(
                item,
                folders,
                file_records(item),
                urls[paired] if alias else frozenset(),
            )
            checks = ALIAS_CHECKS if alias else CHECKS
            mismatches.extend(check_item(entry_id, source, target, checks))
    return mismatches


def format_verify(
    kp: PyKeePass, export: Export, mismatches: list[Mismatch], width: int
) -> str:
    lines = [f"{m.entry_id} {m.check}: {m.reason}" for m in mismatches]
    items = sum(len(matches) for matches in items_by_entry_id(export).values())
    lines.append(
        f"Verified {len(source_entries(kp))} entries against {items} items: "
        f"{len(mismatches)} mismatches."
    )
    return "\n".join(
        textwrap.fill(line, width, subsequent_indent="  ") for line in lines
    )
