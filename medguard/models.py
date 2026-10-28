from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address, ip_network
from medguard.config import EMPLOYEES


@dataclass(frozen=True)
class Event:
    event_id: str
    timestamp: str
    username: str
    role: str
    source_ip: str
    action: str
    status: str
    device_id: str
    event_type: str
    resource: str = "identity.login"

    def __post_init__(self):
        if any(not isinstance(v, str) or not v or len(v) > 200 for v in self.__dict__.values()):
            raise ValueError("Event fields must be nonempty strings of at most 200 characters")
        if any(any(ord(c) < 32 or ord(c) == 127 for c in v) for v in self.__dict__.values()):
            raise ValueError("Event fields must not contain control characters")
        dt = datetime.fromisoformat(self.timestamp)
        if dt.tzinfo is None or dt.utcoffset().total_seconds() != 0:
            raise ValueError("Timestamp must include UTC offset")
        if EMPLOYEES.get(self.username) != self.role:
            raise ValueError("Use a configured fictional employee and matching role")
        if not any(ip_address(self.source_ip) in ip_network(n) for n in
                   ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")):
            raise ValueError("Synthetic IP must use a documentation-reserved range")
        if self.event_type not in ("authentication", "access") or self.status not in ("success", "failure", "denied"):
            raise ValueError("Invalid event type or status")
