import hashlib
import json
import os
import re
import shutil
import uuid

from datetime import datetime, timezone
from pathlib import Path

from core.findings import EvidenceRef, VALID_ROLES


class EvidenceError(ValueError):
    pass


def fingerprint(path):

    digest = hashlib.sha256()
    size = 0

    with Path(path).open("rb") as file:

        for chunk in iter(
            lambda: file.read(65536), b""
        ):
            digest.update(chunk)
            size += len(chunk)

    return digest.hexdigest(), size


class EvidenceStore:

    def __init__(self, root):

        self.root = Path(root).resolve()
        self.root.mkdir(
            parents=True,
            exist_ok=True,
            mode=0o700
        )

    def paths(self, evidence_id):

        if not re.fullmatch(
            r"EV-[a-f0-9]{32}", evidence_id
        ):
            raise EvidenceError("Invalid evidence ID")

        folder = self.root / evidence_id

        if folder.is_symlink():
            raise EvidenceError(
                "Evidence directory cannot be a symlink"
            )

        return (
            folder,
            folder / "evidence.bin",
            folder / "manifest.json"
        )

    def register(self, source, role, source_module):

        source = Path(source)

        if role not in VALID_ROLES:
            raise EvidenceError("Invalid evidence role")

        if not source_module.strip():
            raise EvidenceError("Source module required")

        if source.is_symlink() or not source.is_file():
            raise EvidenceError(
                "Source must be a regular file"
            )

        evidence_id = "EV-" + uuid.uuid4().hex

        folder, payload, manifest = self.paths(
            evidence_id
        )

        folder.mkdir(mode=0o700)

        digest = hashlib.sha256()
        size = 0

        try:

            with source.open("rb") as original:

                before = os.fstat(original.fileno())

                with payload.open("xb") as copy:

                    for chunk in iter(
                        lambda: original.read(65536), b""
                    ):

                        copy.write(chunk)
                        digest.update(chunk)
                        size += len(chunk)

                after = os.fstat(original.fileno())

            if (
                before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns
                or size != before.st_size
            ):
                raise EvidenceError(
                    "Source changed during acquisition"
                )

            payload.chmod(0o600)

            record = {
                "schema_version": "1.0",
                "evidence_id": evidence_id,
                "source_module": source_module,
                "original_filename": source.name,
                "role": role,
                "acquired_utc": datetime.now(
                    timezone.utc
                ).isoformat(),
                "sha256": digest.hexdigest(),
                "size_bytes": size
            }

            with manifest.open("x") as file:
                json.dump(record, file, indent=2)

            manifest.chmod(0o600)

            ref = EvidenceRef(
                evidence_id=evidence_id,
                sha256=record["sha256"],
                role=role
            )

            self.verify(ref)

            return ref

        except Exception:

            shutil.rmtree(folder)
            raise

    def verify(self, ref):

        ref.validate()

        folder, payload, manifest = self.paths(
            ref.evidence_id
        )

        if (
            payload.is_symlink()
            or manifest.is_symlink()
            or not payload.is_file()
            or not manifest.is_file()
        ):
            raise EvidenceError(
                "Evidence or manifest missing or invalid"
            )

        try:
            record = json.loads(manifest.read_text())
        except (OSError, ValueError) as exc:
            raise EvidenceError(
                "Invalid evidence manifest"
            ) from exc

        if record.get("evidence_id") != ref.evidence_id:
            raise EvidenceError("Evidence ID mismatch")

        if record.get("role") != ref.role:
            raise EvidenceError("Evidence role mismatch")

        if record.get("sha256") != ref.sha256:
            raise EvidenceError(
                "Manifest fingerprint mismatch"
            )

        actual_hash, actual_size = fingerprint(payload)

        if actual_hash != ref.sha256:
            raise EvidenceError(
                "Evidence integrity verification failed"
            )

        if actual_size != record.get("size_bytes"):
            raise EvidenceError("Evidence size mismatch")

        return record

    def verify_finding(self, finding):

        finding.validate()

        records = [
            self.verify(ref)
            for ref in finding.evidence
        ]

        return records
