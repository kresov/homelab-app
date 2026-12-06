"""Data model (design §5). NetBox names and meanings, cut down to the homelab.

Every object table has `source`: "docs" (owned by the assets.md import, doc fields locked)
or "app" (made in the UI or API). Discovery writes only `Observation`."""
from datetime import date, datetime, timezone

from sqlalchemy import ForeignKey, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .extensions import db


def utcnow() -> datetime:
    """Naive UTC, the storage convention for every timestamp."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


DOCS = "docs"
APP = "app"


class Aggregate(db.Model):
    __tablename__ = "aggregate"
    id: Mapped[int] = mapped_column(primary_key=True)
    prefix: Mapped[str] = mapped_column(db.String(43), unique=True)
    description: Mapped[str] = mapped_column(db.Text, default="")
    source: Mapped[str] = mapped_column(db.String(8), default=APP)
    created: Mapped[datetime] = mapped_column(default=utcnow)


class Vlan(db.Model):
    __tablename__ = "vlan"
    id: Mapped[int] = mapped_column(primary_key=True)
    vid: Mapped[int] = mapped_column(unique=True)
    name: Mapped[str] = mapped_column(db.String(120))
    description: Mapped[str] = mapped_column(db.Text, default="")
    source: Mapped[str] = mapped_column(db.String(8), default=APP)
    created: Mapped[datetime] = mapped_column(default=utcnow)

    prefixes: Mapped[list["Prefix"]] = relationship(back_populates="vlan")


class Prefix(db.Model):
    __tablename__ = "prefix"
    id: Mapped[int] = mapped_column(primary_key=True)
    prefix: Mapped[str] = mapped_column(db.String(43), unique=True)
    vlan_id: Mapped[int | None] = mapped_column(ForeignKey("vlan.id"))
    status: Mapped[str] = mapped_column(db.String(12), default="active")  # active / reserved / deprecated
    is_pool: Mapped[bool] = mapped_column(default=False)
    sweep_enabled: Mapped[bool] = mapped_column(default=True)
    description: Mapped[str] = mapped_column(db.Text, default="")
    source: Mapped[str] = mapped_column(db.String(8), default=APP)
    created: Mapped[datetime] = mapped_column(default=utcnow)

    vlan: Mapped[Vlan | None] = relationship(back_populates="prefixes")


class IpRange(db.Model):
    __tablename__ = "ip_range"
    id: Mapped[int] = mapped_column(primary_key=True)
    start: Mapped[str] = mapped_column(db.String(15))
    end: Mapped[str] = mapped_column(db.String(15))
    start_int: Mapped[int] = mapped_column(db.BigInteger, index=True)
    end_int: Mapped[int] = mapped_column(db.BigInteger, index=True)
    role: Mapped[str] = mapped_column(db.String(40), default="reserved-block")  # dhcp / reserved-block / text
    description: Mapped[str] = mapped_column(db.Text, default="")
    source: Mapped[str] = mapped_column(db.String(8), default=APP)
    created: Mapped[datetime] = mapped_column(default=utcnow)


class Device(db.Model):
    __tablename__ = "device"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(db.String(120), unique=True)
    device_type: Mapped[str] = mapped_column(db.String(120), default="")
    role: Mapped[str] = mapped_column(db.String(40), default="")
    serial: Mapped[str] = mapped_column(db.String(80), default="")
    description: Mapped[str] = mapped_column(db.Text, default="")
    notes: Mapped[str] = mapped_column(db.Text, default="")
    source: Mapped[str] = mapped_column(db.String(8), default=APP)
    created: Mapped[datetime] = mapped_column(default=utcnow)

    interfaces: Mapped[list["Interface"]] = relationship(back_populates="device", cascade="all, delete-orphan")


class Cluster(db.Model):
    __tablename__ = "cluster"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(db.String(80), unique=True)
    type: Mapped[str] = mapped_column(db.String(80), default="")


class VirtualMachine(db.Model):
    __tablename__ = "virtual_machine"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(db.String(120), unique=True)
    cluster_id: Mapped[int | None] = mapped_column(ForeignKey("cluster.id"))
    host_node: Mapped[str] = mapped_column(db.String(80), default="")
    vmid: Mapped[int | None]
    kind: Mapped[str] = mapped_column(db.String(10), default="qemu")  # qemu / lxc / template
    status: Mapped[str] = mapped_column(db.String(20), default="")
    description: Mapped[str] = mapped_column(db.Text, default="")
    notes: Mapped[str] = mapped_column(db.Text, default="")
    source: Mapped[str] = mapped_column(db.String(8), default=APP)
    created: Mapped[datetime] = mapped_column(default=utcnow)

    cluster: Mapped[Cluster | None] = relationship()
    interfaces: Mapped[list["Interface"]] = relationship(back_populates="vm", cascade="all, delete-orphan")


class Interface(db.Model):
    __tablename__ = "interface"
    __table_args__ = (UniqueConstraint("device_id", "vm_id", "name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("device.id"))
    vm_id: Mapped[int | None] = mapped_column(ForeignKey("virtual_machine.id"))
    name: Mapped[str] = mapped_column(db.String(80))
    mac: Mapped[str | None] = mapped_column(db.String(17))
    vlan_id: Mapped[int | None] = mapped_column(ForeignKey("vlan.id"))
    source: Mapped[str] = mapped_column(db.String(8), default=APP)

    device: Mapped[Device | None] = relationship(back_populates="interfaces")
    vm: Mapped[VirtualMachine | None] = relationship(back_populates="interfaces")
    vlan: Mapped[Vlan | None] = relationship()
    addresses: Mapped[list["IpAddress"]] = relationship(back_populates="interface")

    @property
    def owner(self):
        return self.device or self.vm


class IpAddress(db.Model):
    __tablename__ = "ip_address"
    id: Mapped[int] = mapped_column(primary_key=True)
    address: Mapped[str] = mapped_column(db.String(43))  # host + prefix length, "10.0.100.92/23"
    host: Mapped[str] = mapped_column(db.String(15), index=True)
    host_int: Mapped[int] = mapped_column(db.BigInteger, index=True)
    status: Mapped[str] = mapped_column(db.String(12), default="active")  # active / reserved / deprecated / dhcp
    role: Mapped[str | None] = mapped_column(db.String(12))  # gateway / vip
    dns_name: Mapped[str] = mapped_column(db.String(255), default="")
    assigned_interface_id: Mapped[int | None] = mapped_column(ForeignKey("interface.id"))
    description: Mapped[str] = mapped_column(db.Text, default="")
    source: Mapped[str] = mapped_column(db.String(8), default=APP)
    created: Mapped[datetime] = mapped_column(default=utcnow)
    # app reservations only: after this day, if the address still isn't in use, it goes to the queue
    hold_until: Mapped[date | None] = mapped_column(db.Date)

    interface: Mapped[Interface | None] = relationship(back_populates="addresses")

    @property
    def owner(self):
        return self.interface.owner if self.interface else None

    @property
    def owner_name(self) -> str:
        o = self.owner
        return o.name if o else ""


class Tag(db.Model):
    __tablename__ = "tag"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(db.String(80), unique=True)
    colour: Mapped[str] = mapped_column(db.String(20), default="")


class TagLink(db.Model):
    __tablename__ = "tag_link"
    __table_args__ = (UniqueConstraint("tag_id", "object_type", "object_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tag_id: Mapped[int] = mapped_column(ForeignKey("tag.id"))
    object_type: Mapped[str] = mapped_column(db.String(30))
    object_id: Mapped[int]
    source: Mapped[str] = mapped_column(db.String(8), default=APP)

    tag: Mapped[Tag] = relationship()


class Observation(db.Model):
    __tablename__ = "observation"
    __table_args__ = (UniqueConstraint("address", "source"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    address: Mapped[str] = mapped_column(db.String(15), index=True)
    mac: Mapped[str | None] = mapped_column(db.String(17))
    source: Mapped[str] = mapped_column(db.String(10))  # sweep / proxmox / arp
    detail: Mapped[dict] = mapped_column(db.JSON, default=dict)
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)


class Triage(db.Model):
    __tablename__ = "triage"
    id: Mapped[int] = mapped_column(primary_key=True)
    address: Mapped[str] = mapped_column(db.String(15), unique=True)
    state: Mapped[str] = mapped_column(db.String(16))  # ignored / dhcp-expected
    note: Mapped[str] = mapped_column(db.Text, default="")
    until: Mapped[date | None]
    created: Mapped[datetime] = mapped_column(default=utcnow)


class DocImport(db.Model):
    __tablename__ = "doc_import"
    id: Mapped[int] = mapped_column(primary_key=True)
    run_at: Mapped[datetime] = mapped_column(default=utcnow)
    git_sha: Mapped[str | None] = mapped_column(db.String(64))
    ok: Mapped[bool] = mapped_column(default=False)
    message: Mapped[str | None] = mapped_column(db.Text)
    stats: Mapped[dict | None] = mapped_column(db.JSON)
    warnings: Mapped[list | None] = mapped_column(db.JSON)


class JobRun(db.Model):
    __tablename__ = "job_run"
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(db.String(30), index=True)
    started: Mapped[datetime] = mapped_column(default=utcnow)
    finished: Mapped[datetime | None]
    ok: Mapped[bool | None]
    message: Mapped[str | None] = mapped_column(db.Text)
    stats: Mapped[dict | None] = mapped_column(db.JSON)


class JobRequest(db.Model):
    __tablename__ = "job_request"
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(db.String(30))
    args: Mapped[dict | None] = mapped_column(db.JSON)
    requested_at: Mapped[datetime] = mapped_column(default=utcnow)
    taken_at: Mapped[datetime | None]


class ChangeLog(db.Model):
    __tablename__ = "change_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    time: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(db.String(10))  # ui / api / import
    object_type: Mapped[str] = mapped_column(db.String(30))
    object_id: Mapped[int | None]
    object_repr: Mapped[str] = mapped_column(db.String(255), default="")
    action: Mapped[str] = mapped_column(db.String(10))  # create / update / delete / merge
    before: Mapped[dict | None] = mapped_column(db.JSON)
    after: Mapped[dict | None] = mapped_column(db.JSON)
    client_ip: Mapped[str | None] = mapped_column(db.String(64))
    user_agent: Mapped[str | None] = mapped_column(db.String(255))


# object_type <-> model, used by the change log, tags, lists and the API
OBJECT_TYPES = {
    "aggregate": Aggregate, "vlan": Vlan, "prefix": Prefix, "ip_range": IpRange,
    "ip_address": IpAddress, "device": Device, "virtual_machine": VirtualMachine,
    "interface": Interface, "tag": Tag, "cluster": Cluster,
}


def object_type(obj) -> str:
    return obj.__tablename__
