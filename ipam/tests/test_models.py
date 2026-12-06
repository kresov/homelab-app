from ipam.changelog import record, snapshot
from ipam.extensions import db
from ipam.models import ChangeLog, Device


def test_changelog_record(app):
    d = Device(name="gw-3600", role="firewall")
    db.session.add(d)
    record("ui", d, "create", None, snapshot(d))
    db.session.commit()
    rows = ChangeLog.query.all()
    assert len(rows) == 1
    assert rows[0].object_type == "device"
    assert rows[0].object_id == d.id
    assert rows[0].after["name"] == "gw-3600"
