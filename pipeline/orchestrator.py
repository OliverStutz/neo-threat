"""Pipeline orchestrator — step dispatch, resume algorithm, run_metadata.json maintenance.

Resume algorithm (per architecture §Resume algorithm):
1. Walk linear backbone in order; evaluate "done" criterion per step.
2. For partially-done fan-out steps, read the upstream artifact, enumerate missing children,
   dispatch only those.
3. For step 6, read completed_substeps on each child and dispatch the next sub-agent for
   any threat whose enrichment is incomplete.
4. Halt at --max-step if specified.

Disk artifacts are the ONLY source of truth. run_metadata.step_status is updated as a
side-effect but is NEVER read back to make skip decisions.
"""

from __future__ import annotations

import asyncio
import logging
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from contracts.architecture import ArchitectureOutput
from contracts.component_analysis import ComponentAnalysis
from contracts.document_index import DocumentIndexEntry, DocumentIndex
from contracts.document_inventory import DocumentInventory, RelevanceBand
from contracts.evidence_manifest import EvidenceManifest
from contracts.repo_inventory import RepoInventory
from contracts.repo_tree import RepoTree
from contracts.run_metadata import RunMetadata, StepStatus
from contracts.threat_candidate import ThreatCandidateList
from contracts.threat_finding import ThreatFinding
from contracts.trust_boundary import TrustBoundaryOutput
from contracts.report import ReportOutput
from infrastructure.artifact_store import ArtifactStore
from infrastructure.backend_factory import AgentBackend
from infrastructure.concurrency import ConcurrencyLimiter
from infrastructure.errors import (
    PipelineError,
    QualityGateError,
    QuotaExhaustedError,
    ArtifactValidationError,
)
from pipeline.repo_tree import build_repo_tree

logger = logging.getLogger(__name__)

# Context variables for structured logging
_cv_run_id: ContextVar[str] = ContextVar("run_id", default="")
_cv_step: ContextVar[str] = ContextVar("step", default="")


class RunConfig:
    """Typed container for CLI flags and runtime parameters."""

    def __init__(
        self,
        target_path: Path,
        run_id: str,
        max_step: int | None,
        max_concurrent: int,
        artifacts_dir: Path,
        verbose: bool = False,
        external_doc_paths: list[Path] | None = None,
        auto: bool = False,
    ) -> None:
        self.target_path = target_path
        self.run_id = run_id
        self.max_step = max_step
        self.max_concurrent = max_concurrent
        self.artifacts_dir = artifacts_dir
        self.verbose = verbose
        self.external_doc_paths = external_doc_paths or []
        self.auto = auto


class Orchestrator:
    """Sequences pipeline steps and manages artifact-based resume logic."""

    def __init__(
        self,
        config: RunConfig,
        backend: AgentBackend,
    ) -> None:
        self._config = config
        self._backend = backend
        self._limiter = ConcurrencyLimiter(config.max_concurrent, auto=config.auto)
        run_dir = config.artifacts_dir / config.run_id
        self._store = ArtifactStore(run_dir)
        self._metadata: RunMetadata | None = None

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    async def run(self) -> None:
        """Execute (or resume) the full pipeline up to max_step."""
        _cv_run_id.set(self._config.run_id)
        self._metadata = self._load_or_create_metadata()

        logger.info(
            "pipeline.start run_id=%s target=%s max_step=%s",
            self._config.run_id,
            self._config.target_path,
            self._config.max_step,
        )

        try:
            await self._execute_pipeline()
        except QuotaExhaustedError:
            logger.error("pipeline.quota_exhausted run_id=%s", self._config.run_id)
            raise
        except PipelineError:
            logger.error("pipeline.error run_id=%s", self._config.run_id)
            raise
        finally:
            self._save_metadata()

        logger.info("pipeline.complete run_id=%s", self._config.run_id)

    # ------------------------------------------------------------------
    # Pipeline execution
    # ------------------------------------------------------------------

    async def _execute_pipeline(self) -> None:
        """Linear backbone with fan-out branches."""
        cfg = self._config
        store = self._store

        # ---- Pre-step: repo_tree.json ----
        if not store.exists("repo_tree.json"):
            self._mark_step_running("1a-pre")
            tree = build_repo_tree(cfg.target_path, store)
            self._mark_step_done("1a-pre", replayed=False)
        else:
            logger.info("step.skip step=1a-pre (artifact exists)")
            self._mark_step_done("1a-pre", replayed=True)
        if cfg.max_step is not None and self._step_index("1a-pre") >= cfg.max_step:
            return

        # ---- Step 1a: RepoScannerAgent ----
        if not store.exists("repo_inventory.json"):
            await self._run_step_1a()
        else:
            logger.info("step.skip step=1a")
            self._mark_step_done("1a", replayed=True)
        if self._should_halt("1a"):
            return

        # Steps 1 and 2 run in parallel at the top level.
        # We'll check what's needed and gather accordingly.
        step1_done = store.exists("code_arch.json")
        step2_done = store.exists("doc_arch.json") and store.exists("evidence_manifest.json")

        tasks = []
        if not step1_done:
            tasks.append(self._run_code_extraction_pipeline())
        if not step2_done:
            tasks.append(self._run_doc_extraction_pipeline())

        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for r in results:
                if isinstance(r, BaseException):
                    raise r

        if step1_done:
            self._mark_step_done("1", replayed=True)
        if step2_done:
            self._mark_step_done("2", replayed=True)

        if self._should_halt("2"):
            return

        # ---- Step 3: SynthesizerAgent ----
        if not store.exists("architecture.json"):
            await self._run_step_3()
        else:
            logger.info("step.skip step=3")
            self._mark_step_done("3", replayed=True)
        if self._should_halt("3"):
            return

        # ---- Step 4: TrustBoundaryAgent ----
        if not store.exists("trust_boundaries.json"):
            await self._run_step_4()
        else:
            logger.info("step.skip step=4")
            self._mark_step_done("4", replayed=True)
        if self._should_halt("4"):
            return

        # ---- Step 5a: BFSSweepAgent (fan-out) ----
        await self._run_step_5a_fanout()
        if self._should_halt("5a"):
            return

        # ---- Step 5: ThreatConsolidator ----
        if not store.exists("threat_candidates.json"):
            await self._run_step_5()
        else:
            logger.info("step.skip step=5")
            self._mark_step_done("5", replayed=True)
        if self._should_halt("5"):
            return

        # ---- Step 6: DeepAnalysisPipeline (fan-out, nested) ----
        await self._run_step_6_fanout()
        if self._should_halt("6"):
            return

        # ---- Step 7: AggregatorAgent ----
        if not store.exists("report.json"):
            await self._run_step_7()
        else:
            logger.info("step.skip step=7")
            self._mark_step_done("7", replayed=True)

    # ------------------------------------------------------------------
    # Step 1 — code extraction sub-pipeline
    # ------------------------------------------------------------------

    async def _run_step_1a(self) -> None:
        """Run RepoScannerAgent."""
        from agents.repo_scanner import RepoScannerAgent, RepoScannerInput

        self._mark_step_running("1a")
        tree = self._store.read("repo_tree.json", RepoTree)
        agent = RepoScannerAgent(self._backend, self._limiter)
        inp = RepoScannerInput(
            target_path=str(self._config.target_path),
            repo_tree=tree,
        )
        output, tok_in, tok_out = await self._run_agent_write(
            agent, inp, "repo_inventory.json", "1a"
        )
        self._mark_step_done("1a", tokens_in=tok_in, tokens_out=tok_out)

    async def _run_code_extraction_pipeline(self) -> None:
        """Steps 1b (fan-out) and 1 (synthesizer)."""
        await self._run_step_1b_fanout()
        if not self._store.exists("code_arch.json"):
            await self._run_step_1()

    async def _run_step_1b_fanout(self) -> None:
        """Run ComponentAnalyzerAgent for each component not yet analyzed."""
        from agents.component_analyzer import ComponentAnalyzerAgent, ComponentAnalyzerInput

        inventory = self._store.read("repo_inventory.json", RepoInventory)
        repo_tree = self._store.read("repo_tree.json", RepoTree)
        components = inventory.components
        done = {
            Path(p).stem
            for p in self._store.list_dir("components")
        }
        missing = [c for c in components if c.id not in done]

        if not missing:
            logger.info("step.skip step=1b (all %d components already analyzed)", len(components))
            for c in components:
                self._mark_step_done(f"1b:{c.id}", replayed=True)
            return

        logger.info("step.fanout step=1b total=%d missing=%d", len(components), len(missing))
        self._mark_step_running("1b")

        async def analyze_component(entry):
            agent = ComponentAnalyzerAgent(self._backend, self._limiter)
            inp = ComponentAnalyzerInput(
                component=entry,
                target_path=str(self._config.target_path),
                repo_inventory=inventory,
                repo_tree=repo_tree,
            )
            await self._run_agent_write(
                agent, inp, f"components/{entry.id}.json", f"1b:{entry.id}"
            )

        results = await asyncio.gather(
            *[analyze_component(c) for c in missing],
            return_exceptions=True,
        )
        errors = [r for r in results if isinstance(r, BaseException)]
        successes = len(results) - len(errors)
        logger.info("step.fanout_done step=1b done=%d failed=%d", successes + len(done), len(errors))
        if errors:
            raise errors[0]
        self._mark_step_done("1b")

    async def _run_step_1(self) -> None:
        """Run CodeArchSynthesizer."""
        from agents.code_arch_synthesizer import CodeArchSynthesizer, CodeArchInput

        self._mark_step_running("1")
        component_paths = self._store.list_dir("components")
        analyses = [
            self._store.read(p, ComponentAnalysis)
            for p in component_paths
        ]
        agent = CodeArchSynthesizer(self._backend, self._limiter)
        inp = CodeArchInput(analyses=analyses)
        output, tok_in, tok_out = await self._run_agent_write(
            agent, inp, "code_arch.json", "1"
        )
        self._mark_step_done("1", tokens_in=tok_in, tokens_out=tok_out)

    # ------------------------------------------------------------------
    # Step 2 — document extraction sub-pipeline
    # ------------------------------------------------------------------

    async def _run_doc_extraction_pipeline(self) -> None:
        """Steps 2a (inventory), 2b (fan-out), 2 (extractor)."""
        if not self._store.exists("doc_inventory.json"):
            await self._run_step_2a()
        else:
            self._mark_step_done("2a", replayed=True)

        await self._run_step_2b_fanout()

        if not self._store.exists("doc_arch.json"):
            await self._run_step_2()

    async def _run_step_2a(self) -> None:
        from agents.document_inventory import DocumentInventoryAgent, DocumentInventoryInput

        self._mark_step_running("2a")
        agent = DocumentInventoryAgent(self._backend, self._limiter)
        inp = DocumentInventoryInput(
            target_path=str(self._config.target_path),
            external_doc_paths=[str(p) for p in self._config.external_doc_paths],
        )
        output, tok_in, tok_out = await self._run_agent_write(
            agent, inp, "doc_inventory.json", "2a"
        )
        self._mark_step_done("2a", tokens_in=tok_in, tokens_out=tok_out)

    async def _run_step_2b_fanout(self) -> None:
        from agents.document_indexer import DocumentIndexerAgent, DocumentIndexerInput

        inventory = self._store.read("doc_inventory.json", DocumentInventory)
        relevant = [
            d for d in inventory.documents
            if d.relevance_band in (RelevanceBand.high, RelevanceBand.medium)
        ]
        done = {Path(p).stem for p in self._store.list_dir("doc_index")}
        missing = [d for d in relevant if d.doc_id not in done]

        if not missing:
            logger.info("step.skip step=2b (all %d docs already indexed)", len(relevant))
            return

        self._mark_step_running("2b")

        async def index_doc(doc_entry):
            agent = DocumentIndexerAgent(self._backend, self._limiter)
            inp = DocumentIndexerInput(
                document=doc_entry,
                target_path=str(self._config.target_path),
            )
            await self._run_agent_write(
                agent, inp, f"doc_index/{doc_entry.doc_id}.json", f"2b:{doc_entry.doc_id}"
            )

        results = await asyncio.gather(
            *[index_doc(d) for d in missing],
            return_exceptions=True,
        )
        errors = [r for r in results if isinstance(r, BaseException)]
        if errors:
            raise errors[0]
        self._mark_step_done("2b")

    async def _run_step_2(self) -> None:
        from agents.doc_extractor import DocExtractorAgent, DocExtractorInput

        self._mark_step_running("2")
        inventory = self._store.read("doc_inventory.json", DocumentInventory)
        index_paths = self._store.list_dir("doc_index")
        index_entries = {
            Path(p).stem: self._store.read(p, DocumentIndexEntry)
            for p in index_paths
        }
        doc_index = DocumentIndex(entries=index_entries)
        agent = DocExtractorAgent(self._backend, self._limiter)
        inp = DocExtractorInput(
            doc_index=doc_index,
            inventory=inventory,
        )
        # DocExtractorAgent produces both doc_arch and evidence_manifest atomically
        doc_arch, evidence_manifest, tok_in, tok_out = await agent.run_and_write_both(
            inp, self._store
        )
        self._mark_step_done("2", tokens_in=tok_in, tokens_out=tok_out)

    # ------------------------------------------------------------------
    # Steps 3, 4
    # ------------------------------------------------------------------

    async def _run_step_3(self) -> None:
        from agents.synthesizer import SynthesizerAgent, SynthesizerInput

        self._mark_step_running("3")
        code_arch = self._store.read("code_arch.json", ArchitectureOutput)
        doc_arch = self._store.read("doc_arch.json", ArchitectureOutput)
        agent = SynthesizerAgent(self._backend, self._limiter)
        inp = SynthesizerInput(code_arch=code_arch, doc_arch=doc_arch)
        output, tok_in, tok_out = await self._run_agent_write(
            agent, inp, "architecture.json", "3"
        )
        self._mark_step_done("3", tokens_in=tok_in, tokens_out=tok_out)

    async def _run_step_4(self) -> None:
        from agents.trust_boundary import TrustBoundaryAgent, TrustBoundaryInput

        self._mark_step_running("4")
        arch = self._store.read("architecture.json", ArchitectureOutput)
        agent = TrustBoundaryAgent(self._backend, self._limiter)
        inp = TrustBoundaryInput(architecture=arch)
        output, tok_in, tok_out = await self._run_agent_write(
            agent, inp, "trust_boundaries.json", "4"
        )
        self._mark_step_done("4", tokens_in=tok_in, tokens_out=tok_out)

    # ------------------------------------------------------------------
    # Step 5 — BFS sweep fan-out + consolidation
    # ------------------------------------------------------------------

    async def _run_step_5a_fanout(self) -> None:
        from agents.bfs_sweep import BFSSweepAgent, BFSSweepInput
        from contracts.repo_inventory import ComponentType

        inventory = self._store.read("repo_inventory.json", RepoInventory)
        trust = self._store.read("trust_boundaries.json", TrustBoundaryOutput)
        arch = self._store.read("architecture.json", ArchitectureOutput)

        # Derive perspectives deterministically
        perspectives: list[dict] = []

        # Per-component perspectives
        component_type_map = {
            ComponentType.service: "service",
            ComponentType.pipeline: "pipeline",
            ComponentType.infra: "iac",
            ComponentType.worker: "worker",
            ComponentType.library: "library",
        }
        for comp in inventory.components:
            ptype = component_type_map.get(comp.type, "service")
            perspectives.append({
                "perspective_id": f"comp_{comp.id}",
                "perspective_type": ptype,
                "source_artifact_ref": f"components/{comp.id}.json",
                "source_data": comp,
            })

        # OpenAPI/spec perspectives from doc inventory (if it exists)
        if self._store.exists("doc_inventory.json"):
            doc_inv = self._store.read("doc_inventory.json", DocumentInventory)
            from contracts.document_inventory import DocumentType
            for doc in doc_inv.documents:
                if doc.type in (DocumentType.openapi, DocumentType.swagger, DocumentType.asyncapi):
                    perspectives.append({
                        "perspective_id": f"spec_{doc.doc_id}",
                        "perspective_type": "openapi_spec",
                        "source_artifact_ref": f"doc_index/{doc.doc_id}.json",
                        "source_data": doc,
                    })
                elif doc.type in (
                    DocumentType.image,
                    DocumentType.diagram_drawio,
                    DocumentType.diagram_lucid,
                ):
                    perspectives.append({
                        "perspective_id": f"dfd_{doc.doc_id}",
                        "perspective_type": "dfd_view",
                        "source_artifact_ref": f"doc_index/{doc.doc_id}.json",
                        "source_data": doc,
                    })

        # Architecture-wide perspective (always)
        perspectives.append({
            "perspective_id": "arch_wide",
            "perspective_type": "architecture_wide",
            "source_artifact_ref": "architecture.json",
            "source_data": arch,
        })

        # Documentation gap perspective (always)
        if self._store.exists("evidence_manifest.json"):
            manifest = self._store.read("evidence_manifest.json", EvidenceManifest)
            perspectives.append({
                "perspective_id": "doc_gap",
                "perspective_type": "documentation_gap",
                "source_artifact_ref": "evidence_manifest.json",
                "source_data": manifest,
            })

        done = {Path(p).stem for p in self._store.list_dir("sweeps")}
        missing = [p for p in perspectives if p["perspective_id"] not in done]

        if not missing:
            logger.info("step.skip step=5a (all %d perspectives done)", len(perspectives))
            return

        self._mark_step_running("5a")

        async def run_sweep(persp):
            agent = BFSSweepAgent(self._backend, self._limiter)
            inp = BFSSweepInput(
                perspective_id=persp["perspective_id"],
                perspective_type=persp["perspective_type"],
                source_artifact_ref=persp["source_artifact_ref"],
                source_data=persp["source_data"],
                trust_boundaries=trust,
                architecture=arch,
            )
            await self._run_agent_write(
                agent, inp,
                f"sweeps/{persp['perspective_id']}.json",
                f"5a:{persp['perspective_id']}"
            )

        results = await asyncio.gather(
            *[run_sweep(p) for p in missing],
            return_exceptions=True,
        )
        errors = [r for r in results if isinstance(r, BaseException)]
        if errors:
            raise errors[0]
        self._mark_step_done("5a")

    async def _run_step_5(self) -> None:
        from agents.threat_consolidator import ThreatConsolidator, ThreatConsolidatorInput
        from contracts.threat_candidate import PerspectiveSweepOutput

        self._mark_step_running("5")
        sweep_paths = self._store.list_dir("sweeps")
        sweeps = [self._store.read(p, PerspectiveSweepOutput) for p in sweep_paths]
        agent = ThreatConsolidator(self._backend, self._limiter)
        inp = ThreatConsolidatorInput(sweeps=sweeps)
        output, tok_in, tok_out = await self._run_agent_write(
            agent, inp, "threat_candidates.json", "5"
        )
        self._mark_step_done("5", tokens_in=tok_in, tokens_out=tok_out)

    # ------------------------------------------------------------------
    # Step 6 — deep analysis fan-out with nested enrichment
    # ------------------------------------------------------------------

    async def _run_step_6_fanout(self) -> None:
        from pipeline.deep_phase import run_deep_phase

        candidate_list = self._store.read("threat_candidates.json", ThreatCandidateList)
        arch = self._store.read("architecture.json", ArchitectureOutput)
        repo_inventory = self._store.read("repo_inventory.json", RepoInventory)
        repo_tree = self._store.read("repo_tree.json", RepoTree)

        self._mark_step_running("6")

        # Adversarial threats: full 6a-6e enrichment.
        results = await asyncio.gather(
            *[
                run_deep_phase(
                    candidate=c,
                    store=self._store,
                    backend=self._backend,
                    limiter=self._limiter,
                    target_path=self._config.target_path,
                    architecture=arch,
                    repo_inventory=repo_inventory,
                    repo_tree=repo_tree,
                )
                for c in candidate_list.candidates
            ],
            return_exceptions=True,
        )
        errors = [r for r in results if isinstance(r, BaseException)]
        if errors:
            raise errors[0]

        # Non-threats: skip 6a-6e, persist skeletal ThreatFinding records to
        # non_threat_findings/ so they enter the aggregator's addenda stream
        # with a clear audit trail showing what was acknowledged but skipped.
        for c in candidate_list.non_threat_candidates:
            artifact_rel = f"non_threat_findings/{c.id}.json"
            if self._store.exists(artifact_rel):
                continue
            skeleton = ThreatFinding(
                id=c.id,
                title=c.title,
                stride_category=c.stride_category,
                linddun_category=c.linddun_category,
                affected_component=c.affected_component,
                attack_vector=c.attack_vector,
                trust_boundary_crossed=c.trust_boundary_crossed,
                manifestations=c.manifestations,
                finding_class=c.finding_class,
                validated=True,
                validator_notes="non-threat candidate routed by consolidator; 6a-6e enrichment skipped.",
                completed_substeps=[],
                agent_trail=["non_threat_skip"],
            )
            self._store.write(artifact_rel, skeleton)
            logger.info(
                "step.non_threat_persisted id=%s class=%s",
                c.id, c.finding_class.value if c.finding_class else "unset",
            )

        self._mark_step_done("6")

    # ------------------------------------------------------------------
    # Step 7 — aggregation
    # ------------------------------------------------------------------

    async def _run_step_7(self) -> None:
        """Step 7 is deterministic — pure Python aggregation, no LLM call.

        The aggregation logic (route by validated + finding_class, sort by
        composite_risk, build grouping indexes) is fully encoded in the
        contracts. Computing it in Python eliminates a multi-minute Opus call
        and ~600k round-trip tokens per run.
        """
        from pipeline.aggregate import aggregate_findings

        self._mark_step_running("7")
        threat_paths = self._store.list_dir("threats")
        findings = [self._store.read(p, ThreatFinding) for p in threat_paths]
        non_threat_paths = self._store.list_dir("non_threat_findings")
        non_threat_findings = [
            self._store.read(p, ThreatFinding) for p in non_threat_paths
        ]
        all_findings = findings + non_threat_findings
        logger.info(
            "step.aggregator_input threats=%d non_threats=%d",
            len(findings), len(non_threat_findings),
        )

        report = aggregate_findings(
            findings=all_findings,
            run_id=self._config.run_id,
            target_path=str(self._config.target_path),
        )
        if not report.passes_quality_gate():
            logger.warning(
                "step.aggregator_empty run_id=%s — no findings, addenda, or rejected items",
                self._config.run_id,
            )
        self._store.write("report.json", report)
        self._mark_step_done("7", tokens_in=0, tokens_out=0)
        logger.info("pipeline.report_written path=%s", self._store.run_dir / "report.json")

    # ------------------------------------------------------------------
    # Helper: run agent + quality gate + write (delegates to agent_runner)
    # ------------------------------------------------------------------

    async def _run_agent_write(
        self,
        agent,
        input_data,
        artifact_relative: str,
        step_name: str,
    ) -> tuple[Any, int, int]:
        from infrastructure.agent_runner import run_agent_and_write
        return await run_agent_and_write(
            agent=agent,
            input_data=input_data,
            store=self._store,
            artifact_relative=artifact_relative,
            step_name=step_name,
        )

    # ------------------------------------------------------------------
    # Resume helpers
    # ------------------------------------------------------------------

    def _step_index(self, step_name: str) -> int:
        """Map a step name to its integer index for max_step comparisons."""
        order = {
            "1a-pre": 0, "1a": 1, "1b": 1, "1": 1,
            "2a": 2, "2b": 2, "2": 2,
            "3": 3, "4": 4, "5a": 5, "5": 5,
            "6": 6, "7": 7,
        }
        return order.get(step_name.split(":")[0], 99)

    def _should_halt(self, after_step: str) -> bool:
        """Return True if --max-step means we should stop after this step."""
        if self._config.max_step is None:
            return False
        step_num_map = {
            "1a-pre": 0, "1a": 1, "1b": 1, "1": 1,
            "2a": 2, "2b": 2, "2": 2,
            "3": 3, "4": 4, "5a": 5, "5": 5,
            "6": 6, "7": 7,
        }
        idx = step_num_map.get(after_step, 99)
        return idx >= self._config.max_step

    # ------------------------------------------------------------------
    # run_metadata.json helpers
    # ------------------------------------------------------------------

    def _load_or_create_metadata(self) -> RunMetadata:
        if self._store.exists("run_metadata.json"):
            try:
                return self._store.read("run_metadata.json", RunMetadata)
            except ArtifactValidationError:
                logger.warning("run_metadata.json is corrupt — recreating")
        now = datetime.now(tz=timezone.utc)
        return RunMetadata(
            run_id=self._config.run_id,
            target_path=str(self._config.target_path),
            external_doc_paths=[str(p) for p in self._config.external_doc_paths],
            cli_flags={
                "max_step": self._config.max_step,
                "max_concurrent": self._config.max_concurrent,
                "external_doc_paths": [str(p) for p in self._config.external_doc_paths],
            },
            started_at=now,
            last_activity_at=now,
        )

    def _save_metadata(self) -> None:
        if self._metadata is None:
            return
        self._metadata.last_activity_at = datetime.now(tz=timezone.utc)
        self._store.write("run_metadata.json", self._metadata)

    def _mark_step_running(self, step: str) -> None:
        if self._metadata is None:
            return
        now = datetime.now(tz=timezone.utc)
        self._metadata.step_status[step] = StepStatus(
            status="running",
            started_at=now,
        )
        self._save_metadata()
        logger.info("step.start step=%s", step)

    def _mark_step_done(
        self,
        step: str,
        replayed: bool = False,
        tokens_in: int = 0,
        tokens_out: int = 0,
    ) -> None:
        if self._metadata is None:
            return
        now = datetime.now(tz=timezone.utc)
        existing = self._metadata.step_status.get(step)
        started = existing.started_at if existing and existing.started_at else now
        duration = (now - started).total_seconds()
        self._metadata.step_status[step] = StepStatus(
            status="done",
            started_at=started,
            finished_at=now,
            duration_seconds=duration,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            replayed_from_artifact=replayed,
        )
        self._save_metadata()
        logger.info(
            "step.end step=%s duration=%.1fs tokens_in=%d tokens_out=%d replayed=%s",
            step, duration, tokens_in, tokens_out, replayed,
        )
