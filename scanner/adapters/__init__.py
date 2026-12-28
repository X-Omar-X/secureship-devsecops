"""Registry of available scanners. Add new tools (e.g. Checkov) here."""

from .bandit import BanditAdapter
from .gitleaks import GitleaksAdapter
from .pip_audit import PipAuditAdapter
from .trivy import TrivyAdapter

ADAPTERS = {
    adapter.name: adapter
    for adapter in (GitleaksAdapter, BanditAdapter, PipAuditAdapter, TrivyAdapter)
}
