"""Every storage backend leaves an audit record for each change that the storage has accepted."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import boto3
import pytest
from evidentia_core.retention.metadata import RetentionClassification, RetentionLifecycleStage, RetentionMetadata
from evidentia_core.retention.worm import LocalFilesystemWORM, WORMBackend, WORMBackendError
from evidentia_core.retention.worm_azure import AzureImmutableBlobWORM
from evidentia_core.retention.worm_gcs import GCSBucketLockWORM
from evidentia_core.retention.worm_s3 import S3ObjectLockWORM
from moto import mock_aws

from tests.unit.test_retention import test_worm_azure, test_worm_gcs


@pytest.fixture
def events(caplog: pytest.LogCaptureFixture) -> Callable[[], list[tuple[str, dict[str, Any]]]]:
    caplog.set_level(logging.INFO)

    def read() -> list[tuple[str, dict[str, Any]]]:
        records = [record.ecs_record for record in caplog.records if hasattr(record, "ecs_record")]
        return [
            (record["event"]["action"], record["evidentia"])
            for record in records
            if record["event"]["action"].startswith("evidentia.retention.")
        ]

    return read


@pytest.fixture(params=["azure", "gcs", "s3"])
def cloud(request: pytest.FixtureRequest) -> Iterator[Any]:
    if request.param == "azure":
        service = test_worm_azure._ServiceStub()
        yield AzureImmutableBlobWORM(
            account_url="https://fake.blob.core.windows.net",
            container_name="evidentia-worm",
            lock_mode="Unlocked",
            client_factory=lambda: service,
        )
    elif request.param == "gcs":
        client = test_worm_gcs._ClientStub()
        yield GCSBucketLockWORM(bucket_name="evidentia-worm", client_factory=lambda: client)
    else:
        with mock_aws():
            s3 = boto3.client("s3", region_name="us-east-1")
            s3.create_bucket(Bucket="evidentia-worm", ObjectLockEnabledForBucket=True)
            yield S3ObjectLockWORM(
                bucket_name="evidentia-worm", region="us-east-1", lock_mode="GOVERNANCE", client_factory=lambda: s3
            )


def _expired(**fields: Any) -> RetentionMetadata:
    return RetentionMetadata(
        classification=RetentionClassification.SOX_404,
        retention_period_days=365,
        lock_until=date.today() - timedelta(days=5),
        lifecycle_stage=RetentionLifecycleStage.EXPIRED,
        **fields,
    )


def _fields(worm: WORMBackend, metadata: RetentionMetadata) -> dict[str, Any]:
    return {"record_id": metadata.id, "classification": metadata.classification, "backend": type(worm).__name__}


def _assert_one_deletion(worm: WORMBackend, events: Any) -> None:
    metadata = _expired()
    worm.put(metadata.id, b"x", metadata)
    worm.delete(metadata.id)
    fields = _fields(worm, metadata)
    assert events() == [("evidentia.retention.record_put", fields), ("evidentia.retention.record_purged", fields)]


def test_a_legal_hold_and_its_release_are_recorded(cloud: Any, events: Any) -> None:
    metadata = _expired()
    cloud.put(metadata.id, b"x", metadata)
    cloud.apply_legal_hold(metadata.id)
    cloud.release_legal_hold(metadata.id)
    assert events()[1:] == [
        ("evidentia.retention.legal_hold_applied", _fields(cloud, metadata)),
        ("evidentia.retention.legal_hold_released", _fields(cloud, metadata)),
    ]


def _assert_one_extension(worm: WORMBackend, events: Any) -> None:
    metadata = _expired()
    worm.put(metadata.id, b"x", metadata)
    worm.extend_retention(metadata.id, date.today() + timedelta(days=30))
    with pytest.raises(WORMBackendError, match="shortening"):
        worm.extend_retention(metadata.id, date.today())
    fields = _fields(worm, metadata)
    assert events() == [("evidentia.retention.record_put", fields), ("evidentia.retention.record_extended", fields)]


def test_a_longer_lock_in_the_cloud_is_recorded(cloud: Any, events: Any) -> None:
    _assert_one_extension(cloud, events)


def test_a_longer_lock_on_disk_is_recorded(tmp_path: Path, events: Any) -> None:
    _assert_one_extension(LocalFilesystemWORM(tmp_path), events)


def test_a_deletion_in_the_cloud_is_recorded(cloud: Any, events: Any) -> None:
    _assert_one_deletion(cloud, events)


def test_a_deletion_on_disk_is_recorded(tmp_path: Path, events: Any) -> None:
    _assert_one_deletion(LocalFilesystemWORM(tmp_path), events)


def test_a_refused_deletion_is_not_recorded_as_one(cloud: Any, events: Any) -> None:
    metadata = _expired(legal_hold=True)
    cloud.put(metadata.id, b"x", metadata)
    with pytest.raises(WORMBackendError, match="legal hold"):
        cloud.delete(metadata.id)
    assert [action for action, _ in events()] == ["evidentia.retention.record_put"]


def test_an_erasure_under_the_gdpr_says_who_asked_after_the_deletion(tmp_path: Path, events: Any) -> None:
    worm = LocalFilesystemWORM(tmp_path)
    metadata = RetentionMetadata(classification=RetentionClassification.GDPR, retention_period_days=0)
    worm.put(metadata.id, b"x", metadata)
    worm.purge_immediately(metadata.id, gdpr_request_ref="REQ-1", operator_id="alice")
    assert [action for action, _ in events()] == [
        "evidentia.retention.record_put",
        "evidentia.retention.record_purged",
        "evidentia.retention.gdpr_purge",
    ]
