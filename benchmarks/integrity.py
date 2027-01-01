"""Workbench benchmark dataset integrity controls."""

import hashlib
import json
import re

from collections import Counter
from pathlib import Path

from benchmarks.accuracy import (
    fingerprint,
    validate_dataset
)

VERSION = "1.0"


class IntegrityError(ValueError):
    pass


def require(condition, message):

    if not condition:
        raise IntegrityError(message)


def sha256_file(path):

    digest = hashlib.sha256()

    with Path(path).open("rb") as stream:

        for chunk in iter(
            lambda: stream.read(65536),
            b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def valid_sha(value):

    return (
        isinstance(value, str)
        and re.fullmatch(
            r"[a-f0-9]{64}", value
        ) is not None
    )


def artifact_path(root, relative):

    require(
        isinstance(relative, str)
        and bool(relative),
        "Invalid artifact path"
    )

    root = Path(root).resolve(strict=True)

    relative = Path(relative)

    require(
        not relative.is_absolute(),
        "Absolute artifact path rejected"
    )

    require(
        ".." not in relative.parts,
        "Artifact traversal rejected"
    )

    try:

        candidate = (
            root / relative
        ).resolve(strict=True)

    except FileNotFoundError as exc:

        raise IntegrityError(
            "Missing evidence artifact"
        ) from exc

    require(
        candidate.is_relative_to(root),
        "Artifact outside evidence root"
    )

    require(
        candidate.is_file(),
        "Artifact must be a regular file"
    )

    return candidate


def verify_artifact(root, relative, expected):

    require(
        valid_sha(expected),
        "Invalid evidence fingerprint"
    )

    path = artifact_path(
        root,
        relative
    )

    actual = sha256_file(path)

    require(
        actual == expected,
        "Evidence fingerprint mismatch"
    )

    return path


def identity(value):

    require(
        isinstance(value, str)
        and bool(value.strip()),
        "Missing review identity"
    )

    return value.strip().casefold()


def unique_keys(items):

    result = {}

    for key, value in items:

        require(
            key not in result,
            "Duplicate JSON key"
        )

        result[key] = value

    return result


def review_record(path, case):

    try:

        review = json.loads(
            path.read_text(),
            object_pairs_hook=unique_keys
        )

    except (ValueError, UnicodeError) as exc:

        raise IntegrityError(
            "Invalid ground-truth review record"
        ) from exc

    require(
        isinstance(review, dict),
        "Review record must be an object"
    )

    for key in (
        "case_id",
        "module",
        "vulnerability_class",
        "condition_id",
        "vulnerable",
        "expected_state",
        "automatable",
        "confirmation_method",
        "ground_truth_source",
        "target_group",
        "split",
        "input_sha256"
    ):

        require(
            key in review
            and type(review[key]) is type(case[key])
            and review[key] == case[key],
            "Ground-truth review mismatch: " + key
        )

    require(
        review.get("review_status") == "APPROVED",
        "Ground-truth case not approved"
    )

    return identity(review.get("reviewer"))


def freeze_dataset(dataset, evidence_root):

    cases = validate_dataset(dataset)

    for key in (
        "dataset_id",
        "dataset_version"
    ):

        require(
            isinstance(dataset.get(key), str)
            and dataset[key].strip(),
            "Missing dataset identity: " + key
        )

    developers = dataset.get("developers")

    require(
        isinstance(developers, list)
        and bool(developers),
        "Developer identities required"
    )

    developer_ids = {
        identity(name)
        for name in developers
    }

    groups = {}
    input_splits = {}
    pair_groups = {}
    observations = set()
    split_counts = Counter()
    reviewers = set()

    for case in cases:

        for field in (
            "target_group",
            "input_artifact",
            "input_sha256",
            "truth_artifact",
            "truth_sha256"
        ):

            require(
                isinstance(case.get(field), str)
                and case[field].strip(),
                "Missing integrity field: " + field
            )

        split = case["split"]
        group = case["target_group"]
        input_hash = case["input_sha256"]

        if group in groups:

            require(
                groups[group] == split,
                "Target-group split leakage"
            )

        groups[group] = split

        if input_hash in input_splits:

            require(
                input_splits[input_hash] == split,
                "Duplicate input across dataset splits"
            )

        input_splits[input_hash] = split

        observation = (
            case["module"],
            case["vulnerability_class"],
            case["condition_id"],
            input_hash
        )

        require(
            observation not in observations,
            "Duplicate benchmark observation"
        )

        observations.add(observation)

        pair_id = case.get("pair_id")

        if pair_id:

            if pair_id in pair_groups:

                require(
                    pair_groups[pair_id] == group,
                    "Near-miss target-group mismatch"
                )

            pair_groups[pair_id] = group

        verify_artifact(
            evidence_root,
            case["input_artifact"],
            input_hash
        )

        truth_path = verify_artifact(
            evidence_root,
            case["truth_artifact"],
            case["truth_sha256"]
        )

        reviewer = review_record(
            truth_path,
            case
        )

        require(
            reviewer not in developer_ids,
            "Reviewer is a declared module developer"
        )

        reviewers.add(reviewer)
        split_counts[split] += 1

    require(
        split_counts["development"] > 0,
        "Development split missing"
    )

    require(
        split_counts["holdout"] > 0,
        "Holdout split missing"
    )

    manifest = {
        "integrity_version": VERSION,
        "dataset_id": dataset["dataset_id"],
        "dataset_version": dataset["dataset_version"],
        "dataset_sha256": fingerprint(dataset),
        "case_count": len(cases),
        "split_counts": dict(split_counts),
        "target_group_count": len(groups),
        "unique_input_count": len(input_splits),
        "declared_reviewers": sorted(reviewers),

        "artifact_integrity_verified": True,
        "exact_split_overlap_detected": False,
        "review_labels_match": True,

        # Identity and semantic independence
        # still require external confirmation.
        "independence_verified": False,
        "portfolio_approved": False
    }

    return manifest


def verify_frozen(
    dataset,
    evidence_root,
    manifest,
    trusted_checkpoint
):

    require(
        valid_sha(trusted_checkpoint),
        "Invalid trusted checkpoint"
    )

    require(
        fingerprint(manifest)
        == trusted_checkpoint,
        "Frozen manifest fingerprint mismatch"
    )

    require(
        fingerprint(dataset)
        == manifest.get("dataset_sha256"),
        "Frozen dataset fingerprint mismatch"
    )

    current = freeze_dataset(
        dataset,
        evidence_root
    )

    require(
        current == manifest,
        "Dataset integrity changed"
    )

    return current

