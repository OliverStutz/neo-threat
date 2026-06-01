"""ComponentAnalysis contract — produced by ComponentAnalyzerAgent (step 1b)."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict

from contracts.shared import CodeRef


class EntryPointKind(str, Enum):
    http = "http"
    grpc = "grpc"
    queue = "queue"
    scheduled = "scheduled"
    webhook = "webhook"
    cli = "cli"
    filewatch = "filewatch"
    ipc = "ipc"


class DependencyKind(str, Enum):
    third_party_api = "third_party_api"
    cloud_api = "cloud_api"
    internal_service = "internal_service"
    outbound_webhook = "outbound_webhook"
    package_registry = "package_registry"


class DataStoreKind(str, Enum):
    relational = "relational"
    nosql = "nosql"
    cache = "cache"
    object_storage = "object_storage"
    queue = "queue"
    search = "search"
    secrets = "secrets"
    filesystem = "filesystem"


class EntryPoint(BaseModel):
    """A single entry point for a component."""

    model_config = ConfigDict(extra="forbid")

    kind: EntryPointKind
    descriptor: str
    authenticated: bool | None = None
    auth_mechanism: str | None = None


class Dependency(BaseModel):
    """An outbound dependency of a component."""

    model_config = ConfigDict(extra="forbid")

    kind: DependencyKind
    target: str
    credentials: str | None = None


class DataStore(BaseModel):
    """A data store that a component reads from or writes to."""

    model_config = ConfigDict(extra="forbid")

    kind: DataStoreKind
    name: str
    access_pattern: str


class SecretsHandling(BaseModel):
    """How a component handles secrets and credentials."""

    model_config = ConfigDict(extra="forbid")

    sources: list[str] = []
    hardcoded_candidates: list[CodeRef] = []
    token_validation: str | None = None


class ComponentAnalysis(BaseModel):
    """Deep analysis of a single discovered component."""

    model_config = ConfigDict(extra="forbid")

    component_id: str
    runtime_mode: str
    entry_points: list[EntryPoint] = []
    outbound_dependencies: list[Dependency] = []
    data_stores: list[DataStore] = []
    auth_mechanisms: list[str] = []
    secrets_handling: SecretsHandling = SecretsHandling()
    build_target: str
    deployment_target: str
    elevated_risk_signals: list[str] = []
    signal_coverage: dict[str, bool] = {}

    def passes_quality_gate(self) -> bool:
        """Component analysis must have identified runtime mode and build target."""
        return bool(self.component_id and self.runtime_mode and self.build_target)
