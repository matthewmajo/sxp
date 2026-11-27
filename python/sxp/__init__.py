"""SXP (Scoped Execution Protocol) v0.6 — Thin-waist, zero-dependency execution protocol."""
from .apps import AppConnector, ElicitationNeeded
from .budget import Budget
from .kernel import AgentKernel
from .privacy import Clearance, DataPolicy, FieldRule, Reducer
from .security import Capability, CredentialVault, HardRail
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

__version__ = "0.6.0"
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
    "PrivacyViolationError",
    "Reducer",
    "SQLiteBackend",
    "SXPError",
    "StateDriftError",
    "TaintLevel",
]
