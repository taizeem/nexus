import time

import builders as b
from nexus.core.models import Alert
from nexus.protocols.decoder import decode
from nexus.storage.database import Database


def test_batch_write_retention_and_cap(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    for _ in range(10):
        db.add_packet(decode(b.tcp(payload=b"secret")))
    db.add_alert(Alert(1.0, "r", "low", "low", "a", "b", "d", {"n": 1}))
    assert db.rows("packets") == [] and db.pending == 11
    db.flush()
    assert len(db.rows("packets")) == 10 and "secret" not in str(db.rows("packets"))
    assert db.cleanup(7, max_packet_rows=3) == 7
    assert db.cleanup(1, 100, now=time.time() + 2 * 86400) == 4
    db.close()
