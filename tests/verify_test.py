"""``--verify`` reports every loss class against a hand-built Bitwarden export."""

import base64
import copy
import hashlib
import json
import tempfile
from collections.abc import Callable, Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pykeepass import Entry, PyKeePass, create_database

from kp2bw.exceptions import ConversionError
from kp2bw.verify import (
    Export,
    ExportField,
    ExportItem,
    ExportLogin,
    format_verify,
    load_export,
    verify,
)

TOTP_SECRET = b"12345678901234567890"
TOTP_BASE32 = base64.b32encode(TOTP_SECRET).decode().rstrip("=")
LONG_NOTES = "long-notes-secret " * 800
LONG_FIELD = "long-field-secret " * 400
CREDENTIAL_ID = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
USER_HANDLE = "dXNlci1oYW5kbGU"
EXPIRY = datetime(2099, 1, 2, 3, 4, 5, tzinfo=UTC)
PAST = datetime(2001, 1, 2, 3, 4, 5, tzinfo=UTC)
SECRETS = (
    "pw-",
    "long-notes-secret",
    "long-field-secret",
    "field-value",
    "protected-value",
    "reserved-value",
    "hotp-value",
    "note-text",
    TOTP_BASE32,
    "example.com/secret-path",
    "attachment-bytes",
    CREDENTIAL_ID,
)


def sha256(value: str | bytes) -> str:
    data = value.encode() if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


def field(name: str, value: str, kind: int = 0) -> ExportField:
    return {"name": name, "value": value, "type": kind}


def file_field(index: int, filename: str, data: str | bytes) -> ExportField:
    record = {"id": f"att{index}", "name": sha256(filename), "sha256": sha256(data)}
    return field(f"KP2BW_FILE_{index:064x}", json.dumps(record))


def item(
    entry: Entry,
    *,
    fields: list[ExportField] | None = None,
    folder: str | None = None,
    login: ExportLogin | None = None,
    notes: str | None = None,
) -> ExportItem:
    base: ExportLogin = {
        "username": entry.username,
        "password": entry.password,
        "uris": [],
        "totp": None,
    }
    return {
        "type": 1,
        "name": entry.title or "_untitled",
        "notes": notes if notes is not None else entry.notes,
        "folderId": folder,
        "fields": [
            field("KP2BW_ID", entry.uuid.hex.upper()),
            *(fields or []),
        ],
        "login": base | (login or {}),
        "passwordHistory": [],
    }


class Fixture:
    """One KeePass database with an entry per check and its expected export."""

    def __init__(self, directory: Path) -> None:
        path = directory / "verify.kdbx"
        self.db = create_database(path, password="synthetic")
        self.items: dict[str, ExportItem] = {}
        self.ids: dict[str, str] = {}
        self.add_plain()
        self.add_notes()
        self.add_uris()
        self.add_totp()
        self.add_fields()
        self.add_passkey()
        self.add_history()
        self.add_metadata()
        self.add_attachments()
        self.add_aliases()
        self.add_recycled()
        self.db.save()
        self.kp = PyKeePass(path, password="synthetic")

    def entry(
        self,
        key: str,
        *,
        title: str | None = None,
        username: str | None = None,
        password: str | None = None,
        url: str | None = None,
        notes: str | None = None,
    ) -> Entry:
        entry = self.db.add_entry(
            self.db.root_group,
            key if title is None else title,
            f"user-{key}" if username is None else username,
            f"pw-{key}" if password is None else password,
            url=url,
            notes=notes,
        )
        self.ids[key] = entry.uuid.hex.upper()
        return entry

    def add(self, key: str, value: ExportItem) -> None:
        self.items[key] = value

    def add_plain(self) -> None:
        group = self.db.add_group(self.db.add_group(self.db.root_group, "Web"), "Mail")
        entry = self.db.add_entry(group, "Nested", "user-nested", "pw-nested")
        self.ids["nested"] = entry.uuid.hex.upper()
        self.add("nested", item(entry, folder="folder-mail"))
        self.items["nested"]["name"] = "Mail / Nested"
        untitled = self.entry("untitled", title="")
        self.add("untitled", item(untitled))

    def add_notes(self) -> None:
        inline = self.entry("inline", notes="note-text")
        self.add("inline", item(inline))
        expired = self.entry("expired", notes="note-text")
        expired.expiry_time = PAST
        expired.expires = True
        self.add(
            "expired",
            item(
                expired,
                notes="[EXPIRED] note-text",
                fields=[field("KP2BW_META", json.dumps({"expires": PAST.isoformat()}))],
            ),
        )
        long = self.entry("long", notes=LONG_NOTES)
        self.add(
            "long",
            item(long, notes="", fields=[file_field(1, "notes.txt", LONG_NOTES)]),
        )

    def add_uris(self) -> None:
        entry = self.entry("uris", url="https://example.com/secret-path")
        entry.set_custom_property("KP2A_URL", '"https://exact.example.com/a"')
        entry.set_custom_property("KP2A_URL_1", "https://prefix.example.com/app/*")
        entry.set_custom_property("URL_2", "https://*.regex.example.com/x")
        entry.set_custom_property("AndroidApp", "com.example.one com.example.two")
        self.add(
            "uris",
            item(
                entry,
                login={
                    "uris": [
                        {"uri": "https://example.com/secret-path", "match": None},
                        {"uri": "https://exact.example.com/a", "match": 3},
                        {"uri": "https://prefix.example.com/app/", "match": 2},
                        {
                            "uri": r"https://.*\.regex\.example\.com/x",
                            "match": 4,
                        },
                        {"uri": "androidapp://com.example.one"},
                        {"uri": "androidapp://com.example.two"},
                    ]
                },
            ),
        )

    def add_totp(self) -> None:
        uri = f"otpauth://totp/label?secret={TOTP_BASE32}&digits=8"
        otp = self.entry("otp")
        otp.otp = uri
        self.add("otp", item(otp, login={"totp": uri}))

        hexed = self.entry("hexed")
        hexed.set_custom_property("TimeOtp-Secret-Hex", TOTP_SECRET.hex())
        hexed.set_custom_property("TimeOtp-Period", "60")
        hexed.set_custom_property("TimeOtp-Algorithm", "HMAC-SHA-256")
        self.add(
            "hexed",
            item(
                hexed,
                login={
                    "totp": f"otpauth://totp/hexed?secret={TOTP_BASE32}"
                    "&algorithm=SHA256&digits=6&period=60"
                },
            ),
        )

        steam = self.entry("steam")
        steam.set_custom_property("TOTP Seed", TOTP_BASE32)
        steam.set_custom_property("TOTP Settings", "30;S")
        self.add("steam", item(steam, login={"totp": f"steam://{TOTP_BASE32}"}))

        hotp = self.entry("hotp")
        hotp.set_custom_property("HmacOtp-Secret", "hotp-value")
        hotp.set_custom_property("HmacOtp-Counter", "3")
        self.add(
            "hotp",
            item(
                hotp,
                fields=[
                    field("HmacOtp-Secret", "hotp-value", 1),
                    field("HmacOtp-Counter", "3"),
                ],
            ),
        )

    def add_fields(self) -> None:
        entry = self.entry("fields")
        entry.set_custom_property("Plain", "field-value")
        entry.set_custom_property("Secret", "protected-value", protect=True)
        entry.set_custom_property("KP2BW_ID", "reserved-value", protect=True)
        entry.set_custom_property("Big", LONG_FIELD)
        self.add(
            "fields",
            item(
                entry,
                fields=[
                    field("Plain", "field-value"),
                    field("Secret", "protected-value", 1),
                    field("KeePass:KP2BW_ID:1", "reserved-value", 1),
                    file_field(2, "Big.txt", LONG_FIELD),
                ],
            ),
        )

    def add_passkey(self) -> None:
        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        der = key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        entry = self.entry("passkey")
        for name, value in (
            ("CREDENTIAL_ID", CREDENTIAL_ID),
            ("PRIVATE_KEY_PEM", pem),
            ("RELYING_PARTY", "example.com"),
            ("USER_HANDLE", USER_HANDLE),
            ("FLAG_BE", "1"),
        ):
            entry.set_custom_property(f"KPEX_PASSKEY_{name}", value)
        self.add(
            "passkey",
            item(
                entry,
                login={
                    "fido2Credentials": [
                        {
                            "credentialId": f"b64.{CREDENTIAL_ID}",
                            "keyValue": base64
                            .urlsafe_b64encode(der)
                            .decode()
                            .rstrip("="),
                            "rpId": "example.com",
                            "userHandle": USER_HANDLE,
                        }
                    ]
                },
            ),
        )

    def add_history(self) -> None:
        entry = self.entry("history", password="")
        # Oldest first. The empty first password takes one of the five slots, so
        # "pw-old-0" falls off.
        passwords = ["pw-old-0", "", *(f"pw-old-{n}" for n in range(1, 5))]
        for year, password in enumerate(passwords, start=2010):
            entry.password = password
            entry.mtime = datetime(year, 1, 1, tzinfo=UTC)
            entry.save_history()
        entry.password = "pw-history"
        entry.mtime = datetime(2030, 1, 1, tzinfo=UTC)
        value = item(entry)
        value["passwordHistory"] = [{"password": f"pw-old-{n}"} for n in (4, 3, 2, 1)]
        self.add("history", value)

    def add_metadata(self) -> None:
        entry = self.entry("meta")
        entry.tags = ["alpha", "beta"]
        entry.expiry_time = EXPIRY
        entry.expires = True
        meta = {"expires": EXPIRY.isoformat(), "tags": ["alpha", "beta"]}
        self.add("meta", item(entry, fields=[field("KP2BW_META", json.dumps(meta))]))

    def add_attachments(self) -> None:
        entry = self.entry("files")
        data = b"attachment-bytes"
        entry.add_attachment(self.db.add_binary(data), "file.bin")
        self.add("files", item(entry, fields=[file_field(3, "file.bin", data)]))

    def add_aliases(self) -> None:
        target = self.entry("target", url="https://target.example.com")
        reference = target.uuid.hex.upper()
        self.entry(
            "alias_user",
            username=f"{{REF:U@I:{reference}}}",
            password="pw-target",
            url="https://alias-user.example.com",
        )
        alias = self.entry(
            "alias_password",
            username="user-target",
            password=f"{{REF:P@I:{reference}}}",
            url="https://alias-password.example.com",
        )
        alias.set_custom_property("TimeOtp-Secret-Base32", TOTP_BASE32)
        self.add(
            "target",
            item(
                target,
                login={
                    "totp": TOTP_BASE32,
                    "uris": [
                        {"uri": "https://target.example.com"},
                        {"uri": "https://alias-user.example.com"},
                        {"uri": "https://alias-password.example.com"},
                    ],
                },
            ),
        )

    def add_recycled(self) -> None:
        entry = self.entry("recycled")
        self.recycled = item(entry)
        self.db.trash_entry(entry)

    def export(self, items: dict[str, ExportItem] | None = None) -> Export:
        return {
            "encrypted": False,
            "folders": [{"id": "folder-mail", "name": "Web/Mail"}],
            "items": list(copy.deepcopy(items or self.items).values()),
        }


type Mutation = Callable[[dict[str, ExportItem]], None]


def login(items: dict[str, ExportItem], key: str) -> ExportLogin:
    value = items[key].get("login")
    assert value is not None
    return value


def fields(items: dict[str, ExportItem], key: str) -> list[ExportField]:
    value = items[key].get("fields")
    assert value is not None
    return value


def mutations(fixture: Fixture) -> list[tuple[str, str, str, Mutation]]:
    """``(label, entry key, expected check, mutation)``."""

    def drop_item(items: dict[str, ExportItem]) -> None:
        del items["inline"]

    def extra_item(items: dict[str, ExportItem]) -> None:
        extra = copy.deepcopy(items["inline"])
        extra["fields"] = [field("KP2BW_ID", "0" * 32)]
        items["extra"] = extra

    def duplicate_item(items: dict[str, ExportItem]) -> None:
        items["extra"] = copy.deepcopy(items["inline"])

    def recycled_item(items: dict[str, ExportItem]) -> None:
        items["recycled"] = fixture.recycled

    def name(items: dict[str, ExportItem]) -> None:
        items["inline"]["name"] = "other"

    def folder(items: dict[str, ExportItem]) -> None:
        items["nested"]["folderId"] = None

    def kind(items: dict[str, ExportItem]) -> None:
        items["inline"]["type"] = 2

    def password(items: dict[str, ExportItem]) -> None:
        login(items, "inline")["password"] = "pw-wrong"

    def notes(items: dict[str, ExportItem]) -> None:
        items["inline"]["notes"] = ""

    def long_notes(items: dict[str, ExportItem]) -> None:
        fields(items, "long")[1] = file_field(1, "notes.txt", "other")

    def uri(items: dict[str, ExportItem]) -> None:
        del (login(items, "uris").get("uris") or [])[3]

    def totp(items: dict[str, ExportItem]) -> None:
        login(items, "hexed")["totp"] = TOTP_BASE32[::-1]

    def hidden_otp(items: dict[str, ExportItem]) -> None:
        fields(items, "hotp")[1]["type"] = 0

    def unprotected(items: dict[str, ExportItem]) -> None:
        fields(items, "fields")[3]["type"] = 0

    def oversize(items: dict[str, ExportItem]) -> None:
        del fields(items, "fields")[4]

    def passkey(items: dict[str, ExportItem]) -> None:
        login(items, "passkey")["fido2Credentials"] = []

    def history(items: dict[str, ExportItem]) -> None:
        del (items["history"].get("passwordHistory") or [])[3]

    def tag(items: dict[str, ExportItem]) -> None:
        fields(items, "meta")[1] = field(
            "KP2BW_META",
            json.dumps({"expires": EXPIRY.isoformat(), "tags": ["alpha"]}),
        )

    def attachment(items: dict[str, ExportItem]) -> None:
        fields(items, "files")[1] = file_field(3, "file.bin", b"other")

    def alias_uri(items: dict[str, ExportItem]) -> None:
        del (login(items, "target").get("uris") or [])[1]

    def alias_totp(items: dict[str, ExportItem]) -> None:
        login(items, "target")["totp"] = None

    return [
        ("drop item", "inline", "pairing", drop_item),
        ("extra item", "", "pairing", extra_item),
        ("duplicate item", "inline", "pairing", duplicate_item),
        ("recycled entry exported", "recycled", "pairing", recycled_item),
        ("renamed item", "inline", "name", name),
        ("lost folder", "nested", "folder", folder),
        ("wrong type", "inline", "type", kind),
        ("wrong password", "inline", "credentials", password),
        ("lost notes", "inline", "notes", notes),
        ("wrong notes file", "long", "notes", long_notes),
        ("missing uri", "uris", "uris", uri),
        ("wrong totp secret", "hexed", "totp", totp),
        ("visible otp secret", "hotp", "totp", hidden_otp),
        ("renamed field unprotected", "fields", "fields", unprotected),
        ("lost oversize field", "fields", "fields", oversize),
        ("missing passkey", "passkey", "passkey", passkey),
        ("history gap", "history", "history", history),
        ("tag lost", "meta", "metadata", tag),
        ("attachment hash off", "files", "attachments", attachment),
        ("alias uri lost", "alias_user", "uris", alias_uri),
        ("alias totp lost", "alias_password", "totp", alias_totp),
    ]


def check_clean(fixture: Fixture) -> list[str]:
    found = verify(fixture.kp, fixture.export(fixture.items))
    return [f"clean export: {found}"] if found else []


def check_mutations(fixture: Fixture) -> list[str]:
    failures: list[str] = []
    for label, key, check, mutate in mutations(fixture):
        items = copy.deepcopy(fixture.items)
        mutate(items)
        found = verify(fixture.kp, fixture.export(items))
        expected = {(fixture.ids.get(key, "0" * 32), check)}
        if {(m.entry_id, m.check) for m in found} != expected:
            failures.append(f"{label}: expected {check}, got {found}")
    return failures


def check_render(fixture: Fixture) -> list[str]:
    items = copy.deepcopy(fixture.items)
    for _, _, _, mutate in mutations(fixture)[4:]:
        mutate(items)
    export = fixture.export(items)
    found = verify(fixture.kp, export)
    text = format_verify(fixture.kp, export, found, 40)
    failures: list[str] = []
    if not text.isascii():
        failures.append("render is not ASCII")
    if leaked := [secret for secret in SECRETS if secret in text]:
        failures.append(f"render leaks {len(leaked)} fixture values")
    if any(len(line) > 40 for line in text.splitlines()):
        failures.append("render exceeds the requested width")
    if "mismatches." not in " ".join(text.split()):
        failures.append("render has no summary")
    return failures


def check_non_ascii_name() -> list[str]:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "names.kdbx"
        db = create_database(path, password="synthetic")
        entry = db.add_entry(db.root_group, "n", "u", "p")
        entry.set_custom_property("Clé\nline", "field-value")
        export: Export = {"items": [item(entry)]}
        found = verify(db, export)
        text = format_verify(db, export, found, 80)
    expected = [(entry.uuid.hex.upper(), "fields")]
    if [(m.entry_id, m.check) for m in found] == expected and (
        text.isascii() and "Cl\\xe9\\nline" in text
    ):
        return []
    return [f"non-ASCII field name: {found} {text!r}"]


class Scratch:
    """A small database for one loss class, reloaded as ``--verify`` reads it."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.db = create_database(path, password="synthetic")

    def entry(
        self,
        title: str,
        *,
        username: str = "user",
        password: str = "pw-scratch",
        url: str | None = None,
        properties: dict[str, str] | None = None,
    ) -> Entry:
        entry = self.db.add_entry(
            self.db.root_group, title, username, password, url=url
        )
        for key, value in (properties or {}).items():
            entry.set_custom_property(key, value)
        return entry

    def alias(
        self,
        title: str,
        target: Entry,
        *,
        url: str | None = None,
        properties: dict[str, str] | None = None,
    ) -> Entry:
        return self.entry(
            title,
            username=f"{{REF:U@I:{target.uuid.hex.upper()}}}",
            url=url,
            properties=properties,
        )

    def found(self, *items: ExportItem) -> list[tuple[str, str, str]]:
        self.db.save()
        kp = PyKeePass(self.path, password="synthetic")
        mismatches = verify(kp, {"folders": [], "items": list(items)})
        return [(m.entry_id, m.check, m.reason) for m in mismatches]


@contextmanager
def scratch() -> Generator[Scratch]:
    with tempfile.TemporaryDirectory() as directory:
        yield Scratch(Path(directory) / "scratch.kdbx")


def check_duplicate_uuid() -> list[str]:
    with scratch() as db:
        first = db.entry("first", password="pw-first")
        second = db.entry("second")
        second.uuid = first.uuid
        found = db.found(item(second))
    expected = (first.uuid.hex.upper(), "pairing")
    if [(entry, check) for entry, check, _ in found] == [expected]:
        return []
    return [f"duplicate source UUID: {found}"]


def check_organization_export() -> list[str]:
    with tempfile.TemporaryDirectory() as directory:
        db = create_database(Path(directory) / "org.kdbx", password="synthetic")
        group = db.add_group(db.root_group, "Web")
        entry = db.add_entry(group, "n", "u", "p")
        export = json.loads(
            json.dumps({
                "encrypted": False,
                "collections": [{"id": "c", "name": "Web"}],
                "items": [item(entry)],
            })
        )
        found = verify(db, export)
    return [f"organization export: {found}"] if found else []


def check_unconverted_passkey() -> list[str]:
    properties = {
        "KPEX_PASSKEY_CREDENTIAL_ID": CREDENTIAL_ID,
        "KPEX_PASSKEY_USERNAME": "field-value",
    }
    kept = [field(name, value, 1) for name, value in properties.items()]
    failures: list[str] = []
    for label, stored, lost in (
        ("kept", kept, []),
        ("one lost", kept[:1], ["KPEX_PASSKEY_USERNAME"]),
        ("all lost", [], list(properties)),
    ):
        with scratch() as db:
            entry = db.entry("passkey", properties=properties)
            found = db.found(item(entry, fields=stored))
        expected = ["source passkey is incomplete or unreadable"] + [
            f"{name} not preserved" for name in lost
        ]
        if [reason for _, _, reason in found] != expected:
            failures.append(f"unconverted passkey, {label}: {found}")
    return failures


def check_unmergeable_otp_aliases() -> list[str]:
    """The converter imports each of these aliases as a separate item."""
    uri = f"otpauth://totp/label?secret={TOTP_BASE32}"
    cases: tuple[tuple[str, dict[str, str]], ...] = (
        ("period only", {"TimeOtp-Period": "60"}),
        ("tray settings only", {"TOTP Settings": "30;6"}),
        ("pps digits only", {"TOTPDigits": "8"}),
        ("blank secret", {"TimeOtp-Secret": "   "}),
        (
            "unused setting",
            {"TimeOtp-Secret-Base32": TOTP_BASE32, "TOTPDigits": "6"},
        ),
        (
            "two secrets",
            {
                "TimeOtp-Secret-Base32": TOTP_BASE32,
                "TimeOtp-Secret-Hex": TOTP_SECRET.hex(),
            },
        ),
        ("beside otp", {"otp": uri, "TimeOtp-Secret-Base32": TOTP_BASE32}),
        ("hotp", {"HmacOtp-Secret": "hotp-value"}),
    )
    failures: list[str] = []
    for label, properties in cases:
        with scratch() as db:
            target = db.entry("target")
            custom = dict(properties)
            otp = custom.pop("otp", None)
            alias = db.alias("alias", target, properties=custom)
            if otp:
                alias.otp = otp
            found = db.found(item(target, login={"totp": TOTP_BASE32}))
        expected = [(alias.uuid.hex.upper(), "pairing", "no item")]
        if found != expected:
            failures.append(f"unmergeable alias, {label}: {found}")
    return failures


def check_alias_url_deduplication() -> list[str]:
    with scratch() as db:
        target = db.entry("target", url="https://a.example/app/")
        db.alias(
            "onto referent",
            target,
            properties={"KP2A_URL": "https://a.example/app/*"},
        )
        db.alias("plain sibling", target, url="https://b.example/app/")
        db.alias(
            "onto sibling",
            target,
            properties={"KP2A_URL": '"https://b.example/app/"'},
        )
        uris: ExportLogin = {
            "uris": [
                {"uri": "https://a.example/app/"},
                {"uri": "https://b.example/app/"},
            ]
        }
        found = db.found(item(target, login=uris))
    return [f"alias URL deduplication: {found}"] if found else []


def check_blank_otp_secret() -> list[str]:
    with scratch() as db:
        entry = db.entry("blank", properties={"TimeOtp-Secret": "   "})
        found = db.found(item(entry, fields=[field("TimeOtp-Secret", "   ")]))
    return [f"blank OTP secret: {found}"] if found else []


def check_export_encodings() -> list[str]:
    failures: list[str] = []
    text = json.dumps({"encrypted": False, "items": []})
    with tempfile.TemporaryDirectory() as directory:
        for encoding in ("utf-8", "utf-8-sig", "utf-16"):
            path = Path(directory) / f"{encoding}.json"
            path.write_text(text, encoding=encoding)
            try:
                load_export(path)
            except ConversionError as error:
                failures.append(f"{encoding} export: {error}")
    return failures


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        fixture = Fixture(Path(directory))
        failures = (
            check_clean(fixture) + check_mutations(fixture) + check_render(fixture)
        )
    for check in (
        check_non_ascii_name,
        check_duplicate_uuid,
        check_organization_export,
        check_unconverted_passkey,
        check_unmergeable_otp_aliases,
        check_alias_url_deduplication,
        check_blank_otp_secret,
        check_export_encodings,
    ):
        failures += check()
    if failures:
        raise AssertionError("\n".join(failures))


if __name__ == "__main__":
    main()
