"""SXP (Scoped Execution Protocol) v1.1 — Thin-waist, zero-dependency guarded execution runtime."""
from .apps import AppConnector, ElicitationNeeded
from .budget import Budget
from .kernel import AgentKernel
from .privacy import Clearance, DataPolicy, FieldRule, Reducer
from .policy import ResultProjection
from .security import Capability, CredentialVault, HardRail
from .state import MemoryStateStore, SQLiteStateStore
from .store import FileBackend, HandleStore, MemoryBackend, SQLiteBackend
from .types import (
    BudgetExhaustedError,
    CapabilityEscalationError,
    CoreEnvelope,
    DataClassification,
    EffectClass,
    HardRailViolationError,
    PrivacyViolationError,
    SXPError,
    StateDriftError,
    TaintLevel,
)

__version__ = "1.3.0"
__all__ = [
    "AgentKernel",
    "AppConnector",
    "Budget",
    "BudgetExhaustedError",
    "Capability",
    "CapabilityEscalationError",
    "Clearance",
    "CoreEnvelope",
    "CredentialVault",
    "DataClassification",
    "DataPolicy",
    "EffectClass",
    "ElicitationNeeded",
    "FieldRule",
    "FileBackend",
    "HandleStore",
    "HardRail",
    "HardRailViolationError",
    "MemoryBackend",
    "MemoryStateStore",
    "PrivacyViolationError",
    "Reducer",
    "ResultProjection",
    "SQLiteBackend",
    "SQLiteStateStore",
    "SXPError",
    "StateDriftError",
    "TaintLevel",
]
