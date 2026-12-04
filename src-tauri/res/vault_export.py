# -*- coding: utf-8 -*-
"""Offline password-vault exporter used by the Tauri backend.

Input: one JSON object on stdin. Output: one JSON summary on stdout.
Supported formats: KeePass KDBX and 1Password OPVault.
"""
import base64
import csv
import hashlib
import hmac
import json
import os
import re
import sys
from pathlib import Path


CATEGORIES = {
    "001": "Login", "002": "Credit Card", "003": "Secure Note",
    "004": "Identity", "005": "Password", "099": "Tombstone",
    "100": "Software License", "101": "Bank Account", "102": "Database",
    "103": "Driver License", "104": "Outdoor License", "105": "Membership",
    "106": "Passport", "107": "Rewards", "108": "SSN", "109": "Router",
    "110": "Server", "111": "Email",
}


def safe_name(value, fallback="item"):
    value = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", str(value or "")).strip(" .")
    return (value[:100] or fallback)


def iso(value):
    return value.isoformat() if value is not None and hasattr(value, "isoformat") else None


def export_keepass(req, out_dir):
    from pykeepass import PyKeePass

    kp = PyKeePass(req["vaultPath"], password=req.get("password"), keyfile=req.get("keyfilePath"))
    attachment_root = out_dir / "attachments"
    entries = []
    attachment_count = 0
    for index, entry in enumerate(kp.entries, 1):
        path = list(entry.path or [])
        attachments = []
        for attachment_index, attachment in enumerate(entry.attachments, 1):
            item_dir = attachment_root / ("%04d_%s" % (index, safe_name(entry.title)))
            item_dir.mkdir(parents=True, exist_ok=True)
            filename = safe_name(attachment.filename, "attachment_%d.bin" % attachment_index)
            destination = item_dir / filename
            if destination.exists():
                destination = item_dir / ("%02d_%s" % (attachment_index, filename))
            destination.write_bytes(attachment.data)
            attachments.append(str(destination.relative_to(out_dir)))
            attachment_count += 1
        entries.append({
            "format": "KeePass",
            "uuid": str(entry.uuid),
            "group": "/".join(path[:-1]),
            "title": entry.title or "",
            "username": entry.username or "",
            "password": entry.password or "",
            "url": entry.url or "",
            "notes": entry.notes or "",
            "otp": entry.otp or "",
            "tags": list(entry.tags or []),
            "customFields": dict(entry.custom_properties or {}),
            "attachments": attachments,
            "createdAt": iso(entry.ctime),
            "modifiedAt": iso(entry.mtime),
            "accessedAt": iso(entry.atime),
            "expires": bool(entry.expires),
            "expiryTime": iso(entry.expiry_time),
        })
    return entries, attachment_count


def b64(value):
    return base64.b64decode(value) if value else b""


def decrypt_opdata01(blob, encryption_key, mac_key):
    from Crypto.Cipher import AES

    if len(blob) < 80 or blob[:8] != b"opdata01":
        raise ValueError("invalid opdata01 blob")
    data, expected = blob[:-32], blob[-32:]
    actual = hmac.new(mac_key, data, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, actual):
        raise ValueError("invalid OPVault password or damaged HMAC")
    plaintext_length = int.from_bytes(data[8:16], "little")
    padded = AES.new(encryption_key, AES.MODE_CBC, data[16:32]).decrypt(data[32:])
    if plaintext_length > len(padded):
        raise ValueError("invalid opdata01 plaintext length")
    return padded[-plaintext_length:] if plaintext_length else b""


def derived_pair(secret):
    digest = hashlib.sha512(secret).digest()
    return digest[:32], digest[32:]


def load_js_object(path, prefix):
    text = path.read_text(encoding="utf-8-sig").strip()
    if not text.startswith(prefix):
        raise ValueError("invalid OPVault JavaScript wrapper: " + path.name)
    decoder = json.JSONDecoder()
    value, _ = decoder.raw_decode(text[len(prefix):].lstrip())
    return value


def decrypt_item_keys(encoded, master_enc, master_mac):
    from Crypto.Cipher import AES

    blob = b64(encoded)
    if len(blob) < 80:
        raise ValueError("invalid OPVault item key")
    data, expected = blob[:-32], blob[-32:]
    actual = hmac.new(master_mac, data, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, actual):
        raise ValueError("invalid OPVault item-key HMAC")
    padded = AES.new(master_enc, AES.MODE_CBC, data[:16]).decrypt(data[16:])
    if len(padded) < 64:
        raise ValueError("short OPVault item key")
    return padded[-64:-32], padded[-32:]


def export_opvault(req, out_dir):
    vault = Path(req["vaultPath"])
    profile_dir = vault / "default"
    profile = load_js_object(profile_dir / "profile.js", "var profile=")
    password = req.get("password")
    if password is None:
        raise ValueError("OPVault requires a master password")
    derived = hashlib.pbkdf2_hmac(
        "sha512", password.encode("utf-8"), b64(profile["salt"]), int(profile["iterations"]), 64
    )
    derived_enc, derived_mac = derived[:32], derived[32:]
    master_enc, master_mac = derived_pair(
        decrypt_opdata01(b64(profile["masterKey"]), derived_enc, derived_mac)
    )
    overview_enc, overview_mac = derived_pair(
        decrypt_opdata01(b64(profile["overviewKey"]), derived_enc, derived_mac)
    )

    entries = []
    for band_path in sorted(profile_dir.glob("band_[0123456789ABCDEF].js")):
        band = load_js_object(band_path, "ld(")
        for uuid, raw in band.items():
            try:
                overview = json.loads(decrypt_opdata01(b64(raw.get("o")), overview_enc, overview_mac)) if raw.get("o") else {}
                detail = {}
                if raw.get("k") and raw.get("d"):
                    item_enc, item_mac = decrypt_item_keys(raw["k"], master_enc, master_mac)
                    detail = json.loads(decrypt_opdata01(b64(raw["d"]), item_enc, item_mac))
                fields = detail.get("fields") or []
                sections = detail.get("sections") or []
                username = next((str(f.get("value", "")) for f in fields if f.get("designation") == "username"), "")
                item_password = next((str(f.get("value", "")) for f in fields if f.get("designation") == "password"), "")
                urls = [u.get("u", "") for u in (overview.get("URLs") or []) if isinstance(u, dict)]
                entries.append({
                    "format": "1Password OPVault",
                    "uuid": uuid,
                    "category": CATEGORIES.get(str(raw.get("category", "")), "Unknown"),
                    "title": overview.get("title", ""),
                    "username": username,
                    "password": item_password,
                    "url": overview.get("url", "") or (urls[0] if urls else ""),
                    "urls": urls,
                    "notes": detail.get("notesPlain", ""),
                    "tags": overview.get("tags") or [],
                    "trashed": bool(raw.get("trashed")),
                    "ainfo": overview.get("ainfo", ""),
                    "fields": fields,
                    "sections": sections,
                    "overview": overview,
                })
            except Exception as exc:
                entries.append({
                    "format": "1Password OPVault", "uuid": uuid,
                    "category": CATEGORIES.get(str(raw.get("category", "")), "Unknown"),
                    "error": str(exc), "rawMetadata": {k: v for k, v in raw.items() if k not in {"d", "k", "o"}},
                })
    return entries, 0


def write_outputs(entries, out_dir, fmt, attachment_count):
    json_path = out_dir / "vault_entries.json"
    csv_path = out_dir / "vault_entries.csv"
    json_path.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8-sig")
    columns = ["format", "group", "category", "title", "username", "password", "url", "notes", "otp", "tags", "trashed", "uuid", "extra_json"]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for entry in entries:
            known = {key: entry.get(key, "") for key in columns if key != "extra_json"}
            known["tags"] = ", ".join(entry.get("tags") or [])
            extras = {k: v for k, v in entry.items() if k not in columns}
            known["extra_json"] = json.dumps(extras, ensure_ascii=False, separators=(",", ":"))
            writer.writerow(known)
    return {
        "format": fmt, "outputDir": str(out_dir), "jsonPath": str(json_path),
        "csvPath": str(csv_path), "entryCount": len(entries), "attachmentCount": attachment_count,
    }


def main():
    req = json.load(sys.stdin)
    out_dir = Path(req["outputDir"])
    out_dir.mkdir(parents=True, exist_ok=False)
    profile = req.get("profile")
    if profile == "keepass":
        entries, attachments = export_keepass(req, out_dir)
        summary = write_outputs(entries, out_dir, "KeePass", attachments)
    elif profile == "onepassword" and Path(req["vaultPath"]).is_dir():
        entries, attachments = export_opvault(req, out_dir)
        summary = write_outputs(entries, out_dir, "1Password OPVault", attachments)
    else:
        raise ValueError("当前离线导出器支持 KeePass KDBX 和 1Password OPVault 目录")
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        sys.exit(1)
