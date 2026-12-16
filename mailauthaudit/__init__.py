"""mailauthaudit: audit your own domains' SPF, DKIM and DMARC records for spoofing gaps."""

from .records import Record, load_records
from .audit import Finding, audit_domain, audit_all

__all__ = ["Record", "load_records", "Finding", "audit_domain", "audit_all"]
__version__ = "0.1.0"
