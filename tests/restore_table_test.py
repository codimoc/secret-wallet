from datetime import datetime, timezone
import os
import shutil
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

from secretwallet.constants import Backup, Secret
from secretwallet.storage.aws_dynamo import AWSDynamoTable
from secretwallet.storage.local_sqlite import LocalSqLiteTable
from secretwallet.storage.table import Table
from secretwallet.utils.cryptutils import decrypt, encrypt_key


class TestTableAbstractContract(unittest.TestCase):

    def test_restore_table_is_abstract(self):
        self.assertIn("restore_table", Table.__abstractmethods__)

    def test_list_backups_is_abstract(self):
        self.assertIn("list_backups", Table.__abstractmethods__)

    def test_subclass_without_restore_table_cannot_instantiate(self):
        class IncompleteTable(Table):
            def get_table(self): return self
            def backup_table(self, backup_name): return None
            def list_backups(self, name=None): return []
            def cleanup_table_backups(self, backup_name): pass
            def drop_table(self): pass
            def has_table(self, table_name=None): return False
            def create_table(self, table_name=None): pass
            def insert_record(self, secret, mem_pwd, salt, timestamp): pass
            def insert_encrypted_record(self, secret, timestamp): pass
            def get_record(self, secret): return None
            def update_record_single_info(self, secret, mem_pwd, salt, timestamp): pass
            def update_record_info_dictionary(self, secret, timestamp): pass
            def delete_record(self, secret): pass
            def query_record(self, secret): return []

        with self.assertRaises(TypeError):
            IncompleteTable()

    def test_subclass_without_list_backups_cannot_instantiate(self):
        class IncompleteTable(Table):
            def get_table(self): return self
            def backup_table(self, backup_name): return None
            def restore_table(self, backup_name=None): return None
            def cleanup_table_backups(self, backup_name): pass
            def drop_table(self): pass
            def has_table(self, table_name=None): return False
            def create_table(self, table_name=None): pass
            def insert_record(self, secret, mem_pwd, salt, timestamp): pass
            def insert_encrypted_record(self, secret, timestamp): pass
            def get_record(self, secret): return None
            def update_record_single_info(self, secret, mem_pwd, salt, timestamp): pass
            def update_record_info_dictionary(self, secret, timestamp): pass
            def delete_record(self, secret): pass
            def query_record(self, secret): return []

        with self.assertRaises(TypeError):
            IncompleteTable()


class TestAWSDynamoTableRestore(unittest.TestCase):

    def _make_mock_session(self, list_backups_pages, existing_tables):
        mock_client = MagicMock()
        mock_client.list_backups.side_effect = list_backups_pages

        mock_table_obj = MagicMock()
        mock_resource = MagicMock()
        mock_resource.Table.return_value = mock_table_obj
        mock_resource.tables.all.return_value = [
            MagicMock(table_name=name) for name in existing_tables
        ]

        mock_session = MagicMock()
        mock_session.client.return_value = mock_client
        mock_session.resource.return_value = mock_resource
        return mock_session, mock_client, mock_resource, mock_table_obj

    @patch("secretwallet.storage.aws_dynamo.boto3.session.Session")
    def test_restore_returns_none_when_no_backups(self, mock_session_cls):
        mock_session, mock_client, _, mock_table_obj = self._make_mock_session(
            [{"BackupSummaries": []}],
            ["secrets_table"],
        )
        mock_session_cls.return_value = mock_session

        table = AWSDynamoTable("secrets_table", "test-profile")
        result = table.restore_table()

        self.assertIsNone(result)
        mock_table_obj.delete.assert_not_called()
        mock_client.restore_table_from_backup.assert_not_called()

    @patch("secretwallet.storage.aws_dynamo.boto3.session.Session")
    def test_restore_ignores_unavailable_backups(self, mock_session_cls):
        mock_session, mock_client, _, mock_table_obj = self._make_mock_session(
            [{
                "BackupSummaries": [
                    {
                        "BackupArn": "arn:aws:dynamodb:eu-west-1:123:table/t/backup/1",
                        "BackupName": "backup",
                        "BackupStatus": "CREATING",
                        "BackupCreationDateTime": datetime(2026, 1, 2, tzinfo=timezone.utc),
                    },
                    {
                        "BackupArn": "arn:aws:dynamodb:eu-west-1:123:table/t/backup/2",
                        "BackupName": "backup",
                        "BackupStatus": "DELETED",
                        "BackupCreationDateTime": datetime(2026, 1, 3, tzinfo=timezone.utc),
                    },
                ]
            }],
            ["secrets_table"],
        )
        mock_session_cls.return_value = mock_session

        table = AWSDynamoTable("secrets_table", "test-profile")
        result = table.restore_table()

        self.assertIsNone(result)
        mock_table_obj.delete.assert_not_called()
        mock_client.restore_table_from_backup.assert_not_called()

    @patch("secretwallet.storage.aws_dynamo.boto3.session.Session")
    def test_restore_uses_most_recent_available_backup_with_pagination(self, mock_session_cls):
        arn_old = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/old"
        arn_newest = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/newest"
        arn_creating = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/creating"

        mock_session, mock_client, _, mock_table_obj = self._make_mock_session(
            [
                {
                    "BackupSummaries": [
                        {
                            "BackupArn": arn_old,
                            "BackupName": "backup",
                            "BackupStatus": "AVAILABLE",
                            "BackupCreationDateTime": datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc),
                        }
                    ],
                    "LastEvaluatedBackupArn": arn_old,
                },
                {
                    "BackupSummaries": [
                        {
                            "BackupArn": arn_newest,
                            "BackupName": "other",
                            "BackupStatus": "AVAILABLE",
                            "BackupCreationDateTime": datetime(2026, 1, 2, 10, 0, tzinfo=timezone.utc),
                        },
                        {
                            "BackupArn": arn_creating,
                            "BackupName": "other",
                            "BackupStatus": "CREATING",
                            "BackupCreationDateTime": datetime(2026, 1, 3, 10, 0, tzinfo=timezone.utc),
                        },
                    ]
                },
            ],
            ["secrets_table"],
        )
        mock_session_cls.return_value = mock_session

        table = AWSDynamoTable("secrets_table", "test-profile")
        result = table.restore_table()

        self.assertEqual(arn_newest, result)
        mock_table_obj.delete.assert_called_once()
        mock_table_obj.wait_until_not_exists.assert_called_once()
        mock_client.restore_table_from_backup.assert_called_once_with(
            TargetTableName="secrets_table",
            BackupArn=arn_newest,
        )
        mock_table_obj.wait_until_exists.assert_called_once()

    @patch("secretwallet.storage.aws_dynamo.boto3.session.Session")
    def test_restore_filters_by_backup_name(self, mock_session_cls):
        arn_target_old = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/target-old"
        arn_target_new = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/target-new"
        arn_other_newer = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/other-newer"

        mock_session, mock_client, _, mock_table_obj = self._make_mock_session(
            [{
                "BackupSummaries": [
                    {
                        "BackupArn": arn_target_old,
                        "BackupName": "nightly",
                        "BackupStatus": "AVAILABLE",
                        "BackupCreationDateTime": datetime(2026, 1, 1, tzinfo=timezone.utc),
                    },
                    {
                        "BackupArn": arn_target_new,
                        "BackupName": "nightly",
                        "BackupStatus": "AVAILABLE",
                        "BackupCreationDateTime": datetime(2026, 1, 2, tzinfo=timezone.utc),
                    },
                    {
                        "BackupArn": arn_other_newer,
                        "BackupName": "manual",
                        "BackupStatus": "AVAILABLE",
                        "BackupCreationDateTime": datetime(2026, 1, 5, tzinfo=timezone.utc),
                    },
                ]
            }],
            [],  # table does not currently exist
        )
        mock_session_cls.return_value = mock_session

        table = AWSDynamoTable("secrets_table", "test-profile")
        result = table.restore_table("nightly")

        self.assertEqual(arn_target_new, result)
        mock_table_obj.delete.assert_not_called()
        mock_table_obj.wait_until_not_exists.assert_not_called()
        mock_client.restore_table_from_backup.assert_called_once_with(
            TargetTableName="secrets_table",
            BackupArn=arn_target_new,
        )
        mock_table_obj.wait_until_exists.assert_called_once()

    @patch("secretwallet.storage.aws_dynamo.boto3.session.Session")
    def test_restore_filters_by_backup_name_prefix(self, mock_session_cls):
        arn_old = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/nightly-eu"
        arn_new = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/nightly-us"
        arn_non_prefix = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/my-nightly"

        mock_session, mock_client, _, mock_table_obj = self._make_mock_session(
            [{
                "BackupSummaries": [
                    {
                        "BackupArn": arn_old,
                        "BackupName": "nightly_eu",
                        "BackupStatus": "AVAILABLE",
                        "BackupCreationDateTime": datetime(2026, 1, 1, tzinfo=timezone.utc),
                    },
                    {
                        "BackupArn": arn_new,
                        "BackupName": "nightly_us",
                        "BackupStatus": "AVAILABLE",
                        "BackupCreationDateTime": datetime(2026, 1, 2, tzinfo=timezone.utc),
                    },
                    {
                        "BackupArn": arn_non_prefix,
                        "BackupName": "my_nightly",
                        "BackupStatus": "AVAILABLE",
                        "BackupCreationDateTime": datetime(2026, 1, 5, tzinfo=timezone.utc),
                    },
                ]
            }],
            [],
        )
        mock_session_cls.return_value = mock_session

        table = AWSDynamoTable("secrets_table", "test-profile")
        result = table.restore_table("night")

        self.assertEqual(arn_new, result)
        mock_client.restore_table_from_backup.assert_called_once_with(
            TargetTableName="secrets_table",
            BackupArn=arn_new,
        )
        mock_table_obj.wait_until_exists.assert_called_once()

    @patch("secretwallet.storage.aws_dynamo.boto3.session.Session")
    def test_list_backups_returns_all_available_with_pagination(self, mock_session_cls):
        t1 = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
        t2 = datetime(2026, 1, 2, 10, 0, tzinfo=timezone.utc)
        t3 = datetime(2026, 1, 3, 10, 0, tzinfo=timezone.utc)
        arn_1 = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/1"
        arn_2 = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/2"
        arn_creating = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/3"

        mock_session, _, _, _ = self._make_mock_session(
            [
                {
                    "BackupSummaries": [
                        {
                            "BackupArn": arn_1,
                            "BackupName": "backup_old",
                            "BackupStatus": "AVAILABLE",
                            "BackupCreationDateTime": t1,
                        }
                    ],
                    "LastEvaluatedBackupArn": arn_1,
                },
                {
                    "BackupSummaries": [
                        {
                            "BackupArn": arn_2,
                            "BackupName": "nightly_1",
                            "BackupStatus": "AVAILABLE",
                            "BackupCreationDateTime": t2,
                        },
                        {
                            "BackupArn": arn_creating,
                            "BackupName": "nightly_creating",
                            "BackupStatus": "CREATING",
                            "BackupCreationDateTime": t3,
                        },
                    ]
                },
            ],
            ["secrets_table"],
        )
        mock_session_cls.return_value = mock_session

        table = AWSDynamoTable("secrets_table", "test-profile")
        backups = table.list_backups()

        self.assertEqual(
            [
                Backup(name="nightly_1", id=arn_2, created=t2),
                Backup(name="backup_old", id=arn_1, created=t1),
            ],
            backups,
        )

    @patch("secretwallet.storage.aws_dynamo.boto3.session.Session")
    def test_list_backups_filters_by_name_prefix(self, mock_session_cls):
        t1 = datetime(2026, 1, 1, tzinfo=timezone.utc)
        t2 = datetime(2026, 1, 2, tzinfo=timezone.utc)
        t3 = datetime(2026, 1, 3, tzinfo=timezone.utc)
        arn_1 = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/1"
        arn_2 = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/2"
        arn_3 = "arn:aws:dynamodb:eu-west-1:123:table/t/backup/3"

        mock_session, _, _, _ = self._make_mock_session(
            [{
                "BackupSummaries": [
                    {
                        "BackupArn": arn_1,
                        "BackupName": "nightly_eu",
                        "BackupStatus": "AVAILABLE",
                        "BackupCreationDateTime": t1,
                    },
                    {
                        "BackupArn": arn_2,
                        "BackupName": "nightly_us",
                        "BackupStatus": "AVAILABLE",
                        "BackupCreationDateTime": t2,
                    },
                    {
                        "BackupArn": arn_3,
                        "BackupName": "my_nightly",
                        "BackupStatus": "AVAILABLE",
                        "BackupCreationDateTime": t3,
                    },
                ]
            }],
            ["secrets_table"],
        )
        mock_session_cls.return_value = mock_session

        table = AWSDynamoTable("secrets_table", "test-profile")
        backups = table.list_backups("night")

        self.assertEqual(
            [
                Backup(name="nightly_us", id=arn_2, created=t2),
                Backup(name="nightly_eu", id=arn_1, created=t1),
            ],
            backups,
        )

    @patch("secretwallet.storage.aws_dynamo.boto3.session.Session")
    def test_list_backups_returns_empty_when_no_match(self, mock_session_cls):
        mock_session, _, _, _ = self._make_mock_session(
            [{"BackupSummaries": []}],
            ["secrets_table"],
        )
        mock_session_cls.return_value = mock_session

        table = AWSDynamoTable("secrets_table", "test-profile")
        self.assertEqual([], table.list_backups("missing"))


class TestLocalSqLiteTableRestore(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.salt = encrypt_key("device-password")
        self.mem_pwd = "memorable-password"
        self.table = LocalSqLiteTable("test_secrets")
        self.table.db_path = os.path.join(self.tmp_dir.name, "secretwallet.sqlite")
        self.table.create_table()

    def tearDown(self):
        self.tmp_dir.cleanup()

    def _insert(self, domain, access, uid, pwd):
        secret = Secret(
            domain=domain,
            access=access,
            user_id=uid,
            password=pwd,
            info={"note": f"{domain}:{access}"},
        )
        self.table.insert_record(secret, self.mem_pwd, self.salt)

    def test_restore_returns_none_when_no_backup_exists(self):
        self._insert("d1", "a1", "u1", "p1")
        result = self.table.restore_table()
        self.assertIsNone(result)
        rec = self.table.get_record(Secret(domain="d1", access="a1"))
        self.assertIsNotNone(rec)
        self.assertEqual("p1", decrypt(rec.password, self.mem_pwd, self.salt))

    def test_backup_and_restore_uses_most_recent_backup(self):
        self._insert("d1", "a1", "u1", "pwd_v1")
        b1 = self.table.backup_table("backup")
        self.assertTrue(os.path.isfile(b1))

        time.sleep(0.01)
        self._insert("d1", "a1", "u1", "pwd_v2")
        b2 = self.table.backup_table("backup")
        self.assertTrue(os.path.isfile(b2))
        self.assertNotEqual(b1, b2)

        # Mutate DB after the second backup
        self._insert("d1", "a1", "u1", "pwd_v3")
        self._insert("d2", "a2", "u2", "extra")

        restored = self.table.restore_table("backup")
        self.assertEqual(b2, restored)

        rec1 = self.table.get_record(Secret(domain="d1", access="a1"))
        self.assertEqual("pwd_v2", decrypt(rec1.password, self.mem_pwd, self.salt))
        self.assertIsNone(self.table.get_record(Secret(domain="d2", access="a2")))

    def test_restore_filters_by_backup_name_and_defaults_to_latest_overall(self):
        self._insert("d1", "a1", "u1", "from_first")
        b1 = self.table.backup_table("first")

        time.sleep(0.01)
        self._insert("d1", "a1", "u1", "from_second")
        b2 = self.table.backup_table("second")

        self.table.delete_record(Secret(domain="d1", access="a1"))
        self.assertIsNone(self.table.get_record(Secret(domain="d1", access="a1")))

        # Restoring specific backup_name gets "first" even though "second" is newer
        self.assertEqual(b1, self.table.restore_table("first"))
        rec = self.table.get_record(Secret(domain="d1", access="a1"))
        self.assertEqual("from_first", decrypt(rec.password, self.mem_pwd, self.salt))

        # Restoring without backup_name picks the most recent backup overall ("second")
        self.assertEqual(b2, self.table.restore_table())
        rec = self.table.get_record(Secret(domain="d1", access="a1"))
        self.assertEqual("from_second", decrypt(rec.password, self.mem_pwd, self.salt))

    def test_restore_filters_by_backup_name_prefix(self):
        self._insert("d1", "a1", "u1", "from_eu")
        self.table.backup_table("nightly_eu")

        time.sleep(0.01)
        self._insert("d1", "a1", "u1", "from_us")
        b_us = self.table.backup_table("nightly_us")

        time.sleep(0.01)
        self._insert("d1", "a1", "u1", "from_other")
        self.table.backup_table("my_nightly")

        self.table.delete_record(Secret(domain="d1", access="a1"))

        restored = self.table.restore_table("night")
        self.assertEqual(b_us, restored)
        rec = self.table.get_record(Secret(domain="d1", access="a1"))
        self.assertEqual("from_us", decrypt(rec.password, self.mem_pwd, self.salt))

    def test_restore_after_db_file_deleted(self):
        self._insert("d1", "a1", "u1", "saved_pwd")
        b1 = self.table.backup_table("backup")

        os.remove(self.table.db_path)
        self.assertFalse(os.path.exists(self.table.db_path))

        restored = self.table.restore_table()
        self.assertEqual(b1, restored)
        self.assertTrue(os.path.exists(self.table.db_path))
        rec = self.table.get_record(Secret(domain="d1", access="a1"))
        self.assertEqual("saved_pwd", decrypt(rec.password, self.mem_pwd, self.salt))

    def test_restore_supports_plain_non_timestamped_backup_file(self):
        self._insert("d1", "a1", "u1", "legacy_pwd")
        plain_backup = os.path.join(self.tmp_dir.name, "manual.sqlite")
        shutil.copy(self.table.db_path, plain_backup)

        self.table.delete_record(Secret(domain="d1", access="a1"))
        self.assertIsNone(self.table.get_record(Secret(domain="d1", access="a1")))

        self.assertEqual(plain_backup, self.table.restore_table("manual"))
        rec = self.table.get_record(Secret(domain="d1", access="a1"))
        self.assertEqual("legacy_pwd", decrypt(rec.password, self.mem_pwd, self.salt))

    def test_cleanup_removes_only_matching_backups(self):
        self._insert("d1", "a1", "u1", "pwd1")
        b1 = self.table.backup_table("backup")
        b2 = self.table.backup_table("backup")
        other = self.table.backup_table("keep")

        self.table.cleanup_table_backups("backup")

        self.assertFalse(os.path.exists(b1))
        self.assertFalse(os.path.exists(b2))
        self.assertTrue(os.path.exists(other))
        self.assertTrue(os.path.exists(self.table.db_path))
        self.assertIsNone(self.table.restore_table("backup"))

    def test_list_backups_returns_empty_and_ignores_main_db_and_other_files(self):
        with open(os.path.join(self.tmp_dir.name, "backup_notes.txt"), "w") as f:
            f.write("not a sqlite backup")

        self.assertEqual([], self.table.list_backups())
        self.assertEqual([], self.table.list_backups("secret"))

    def test_list_backups_returns_all_sorted_newest_first_and_filters_by_prefix(self):
        self._insert("d1", "a1", "u1", "pwd1")
        b1 = self.table.backup_table("nightly_eu")
        time.sleep(0.01)
        b2 = self.table.backup_table("nightly_us")
        time.sleep(0.01)
        plain_other = os.path.join(self.tmp_dir.name, "my_nightly.sqlite")
        shutil.copy(self.table.db_path, plain_other)

        all_backups = self.table.list_backups()
        self.assertEqual([plain_other, b2, b1], [b.id for b in all_backups])
        self.assertEqual(
            [
                "my_nightly",
                os.path.splitext(os.path.basename(b2))[0],
                os.path.splitext(os.path.basename(b1))[0],
            ],
            [b.name for b in all_backups],
        )
        for b in all_backups:
            self.assertIsInstance(b, Backup)
            self.assertIsInstance(b.created, datetime)
            self.assertEqual(timezone.utc, b.created.tzinfo)

        filtered = self.table.list_backups("night")
        self.assertEqual([b2, b1], [b.id for b in filtered])
        self.assertEqual([], self.table.list_backups("does_not_exist"))

    def test_list_backups_returns_empty_when_dir_missing(self):
        missing_table = LocalSqLiteTable("test_secrets")
        missing_table.db_path = os.path.join(self.tmp_dir.name, "nonexistent", "secretwallet.sqlite")
        self.assertEqual([], missing_table.list_backups())


if __name__ == "__main__":
    unittest.main()
