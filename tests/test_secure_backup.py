import sqlite3
import pytest
from cryptography.exceptions import InvalidTag
from edgechaindb.advanced_security import StorageCipher
from edgechaindb.secure_backup import create,restore

def test_backup_authenticated_restore(tmp_path):
    source,backup,target=[tmp_path/n for n in ("source.db","backup.qeb","restored.db")]
    with sqlite3.connect(source) as db:
        db.execute("CREATE TABLE payload(value)")
        db.execute("INSERT INTO payload VALUES(?)",("confidential backup payload",))
    c=StorageCipher(b"k"*32)
    create(source,backup,c)
    assert b"confidential backup payload" not in backup.read_bytes()
    restore(backup,target,c)
    with sqlite3.connect(target) as db:
        assert db.execute("SELECT value FROM payload").fetchone()[0]=="confidential backup payload"
    with pytest.raises(FileExistsError):restore(backup,target,c)
    with pytest.raises(InvalidTag):restore(backup,tmp_path/"bad",StorageCipher(b"j"*32))
