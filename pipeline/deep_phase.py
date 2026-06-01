"""Deep analysis pipeline — step 6.

Per-threat sequential enrichment loop: 6a → 6b → 6c → 6d → 6e.
Reads existing ThreatFinding (or seeds from ThreatCandidate), skips completed sub-steps,
writes atomically after every sub-agent.

Across threats everything runs in parallel under the global ConcurrencyLimiter.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from contracts.architecture import ArchitectureOutput
from contracts.repo_inventory import RepoInventory
from contracts.repo_tree import RepoTree
from contracts.threat_candidate import ThreatCandidate
from contracts.threat_finding import ThreatFinding, SubStep
from infrastructure.artifact_store import ArtifactStore
from infrastructure.backend_factory import AgentBackend
from infrastructure.concurrency import ConcurrencyLimiter
from infrastructure.errors import QualityGateError
from pipeline.scope_resolver import paths_for_threat

logger = logging.getLogger(__name__)

_ALL_SUBSTEPS = [
    SubStep.step_6a, SubStep.step_6b, SubStep.step_6c, SubStep.step_6d, SubStep.step_6e,
    SubStep.step_6g, SubStep.step_6h,
    SubStep.step_6i, SubStep.step_6j,
]

# Max times 6g may be re-run when 6h rejects its output.
_CLASSIFIER_MAX_RETRIES = 2

# Max times 6i may be re-run when 6j rejects its output.
_ATTCK_CLASSIFIER_MAX_RETRIES = 2


async def run_deep_phase(
    candidate: ThreatCandidate,
    store: ArtifactStore,
    backend: AgentBackend,
    limiter: ConcurrencyLimiter,
    target_path: Path,
    architecture: ArchitectureOutput,
    repo_inventory: RepoInventory,
    repo_tree: RepoTree,
) -> None:
    """Run all 6a–6e sub-agents for one threat, resuming from where it left off."""
    threat_id = candidate.id
    artifact_rel = f"threats/{threat_id}.json"

    # Load or seed the ThreatFinding artifact
    if store.exists(artifact_rel):
        finding = store.read(artifact_rel, ThreatFinding)
        logger.debug("deep_phase.resume threat_id=%s completed=%s", threat_id, finding.completed_substeps)
    else:
        # Seed from ThreatCandidate — copy all candidate fields
        finding = ThreatFinding(
            id=candidate.id,
            title=candidate.title,
            stride_category=candidate.stride_category,
            linddun_category=candidate.linddun_category,
            affected_component=candidate.affected_component,
            attack_vector=candidate.attack_vector,
            trust_boundary_crossed=candidate.trust_boundary_crossed,
            completed_substeps=[],
            agent_trail=[],
        )
        store.write(artifact_rel, finding)

    completed = set(finding.completed_substeps)

    for substep in _ALL_SUBSTEPS:
        if substep in completed:
            logger.debug("deep_phase.skip threat_id=%s substep=%s", threat_id, substep.value)
            continue

        # 6h is the deterministic CWE validator. If it rejects 6g's output we
        # re-run 6g (bounded by _CLASSIFIER_MAX_RETRIES). Done inline because
        # the retry decision is owned by the orchestrator, not the agents.
        if substep == SubStep.step_6h:
            finding = await _run_classification_validation_loop(
                finding=finding,
                store=store,
                artifact_rel=artifact_rel,
                backend=backend,
                limiter=limiter,
            )
            continue

        # 6j mirrors 6h for the ATT&CK classifier (6i). Also derives the
        # associated tactic ids programmatically when the technique ids are valid.
        if substep == SubStep.step_6j:
            finding = await _run_attack_validation_loop(
                finding=finding,
                store=store,
                artifact_rel=artifact_rel,
                backend=backend,
                limiter=limiter,
            )
            continue

        logger.info("deep_phase.substep threat_id=%s substep=%s", threat_id, substep.value)
        finding = await _run_substep(
            substep=substep,
            finding=finding,
            store=store,
            artifact_rel=artifact_rel,
            backend=backend,
            limiter=limiter,
            target_path=target_path,
            architecture=architecture,
            repo_inventory=repo_inventory,
            repo_tree=repo_tree,
        )

    # Final quality gate — log non-passing findings instead of aborting the run.
    # The artifact is still written; aggregator (step 7) can filter or flag them.
    if not finding.passes_quality_gate():
        logger.warning(
            "deep_phase.quality_gate_warning threat_id=%s artifact=%s validated=%s conflicts=%d mitigations=%d",
            threat_id, artifact_rel, finding.validated,
            len(finding.conflicts or []), len(finding.mitigations or []),
        )


async def _run_substep(
    substep: SubStep,
    finding: ThreatFinding,
    store: ArtifactStore,
    artifact_rel: str,
    backend: AgentBackend,
    limiter: ConcurrencyLimiter,
    target_path: Path,
    architecture: ArchitectureOutput,
    repo_inventory: RepoInventory,
    repo_tree: RepoTree,
) -> ThreatFinding:
    """Run a single sub-step agent, merge output into finding, write artifact."""

    if substep == SubStep.step_6a:
        from agents.threat_analyzer import ThreatAnalyzerAgent, ThreatAnalyzerInput
        agent = ThreatAnalyzerAgent(backend, limiter)
        inp = ThreatAnalyzerInput(finding=finding, architecture=architecture)
        output, resp = await agent.run(inp)
        finding = _merge_6a(finding, output)

    elif substep == SubStep.step_6b:
        from agents.code_matcher import CodeMatcherAgent, CodeMatcherInput
        agent = CodeMatcherAgent(backend, limiter)
        relevant = sorted(paths_for_threat(finding, repo_inventory, repo_tree))
        logger.debug(
            "deep_phase.6b_scope threat_id=%s relevant_paths=%d",
            finding.id, len(relevant),
        )
        inp = CodeMatcherInput(
            finding=finding,
            target_path=str(target_path),
            relevant_paths=relevant,
        )
        output, resp = await agent.run(inp)
        finding = _merge_6b(finding, output)

    elif substep == SubStep.step_6c:
        from agents.evaluator import EvaluatorAgent, EvaluatorInput
        agent = EvaluatorAgent(backend, limiter)
        inp = EvaluatorInput(finding=finding)
        output, resp = await agent.run(inp)
        finding = _merge_6c(finding, output)

    elif substep == SubStep.step_6d:
        from agents.validator import ValidatorAgent, ValidatorInput
        agent = ValidatorAgent(backend, limiter)
        inp = ValidatorInput(finding=finding)
        output, resp = await agent.run(inp)
        finding = _merge_6d(finding, output)

    elif substep == SubStep.step_6e:
        from agents.mitigation import MitigationAgent, MitigationInput
        agent = MitigationAgent(backend, limiter)
        relevant = sorted(paths_for_threat(finding, repo_inventory, repo_tree))
        inp = MitigationInput(
            finding=finding,
            architecture=architecture,
            relevant_paths=relevant,
            target_path=str(target_path),
        )
        output, resp = await agent.run(inp)
        finding = _merge_6e(finding, output)

    elif substep == SubStep.step_6g:
        from agents.classifier import ClassifierAgent, ClassifierInput
        agent = ClassifierAgent(backend, limiter)
        # On first call previous_rejected_ids is empty; retries pass the prior
        # bad ids via _run_classification_validation_loop instead of this path.
        inp = ClassifierInput(finding=finding, previous_rejected_ids=[])
        output, resp = await agent.run(inp)
        finding = _merge_6g(finding, output)

    elif substep == SubStep.step_6i:
        from agents.attack_classifier import ATTCKClassifierAgent, ATTCKClassifierInput
        agent = ATTCKClassifierAgent(backend, limiter)
        # On first call previous_rejected_ids is empty; retries pass the prior
        # bad ids via _run_attack_validation_loop instead.
        inp = ATTCKClassifierInput(finding=finding, previous_rejected_ids=[])
        output, resp = await agent.run(inp)
        finding = _merge_6i(finding, output)

    else:
        raise ValueError(f"Unknown substep: {substep}")

    # Mark substep complete and record in agent_trail
    completed = list(finding.completed_substeps)
    if substep not in completed:
        completed.append(substep)

    agent_trail = list(finding.agent_trail)
    agent_trail.append(substep.value)

    # Build updated finding with meta fields updated
    updated_data = finding.model_dump()
    updated_data["completed_substeps"] = completed
    updated_data["agent_trail"] = agent_trail
    finding = ThreatFinding.model_validate(updated_data)

    # Atomic write after every sub-step
    store.write(artifact_rel, finding)
    logger.debug("deep_phase.substep_written threat_id=%s substep=%s", finding.id, substep.value)
    return finding


# ------------------------------------------------------------------
# Merge helpers — each adds only the fields for its sub-step
# ------------------------------------------------------------------

def _merge_6a(finding: ThreatFinding, output: Any) -> ThreatFinding:
    data = finding.model_dump()
    data["attack_scenario"] = output.attack_scenario
    data["prerequisites"] = output.prerequisites
    return ThreatFinding.model_validate(data)


def _merge_6b(finding: ThreatFinding, output: Any) -> ThreatFinding:
    data = finding.model_dump()
    data["vulnerable_files_and_functions"] = [
        r.model_dump() for r in output.vulnerable_files_and_functions
    ]
    data["code_evidence"] = output.code_evidence
    data["code_confirmed"] = output.code_confirmed
    data["evidence_tier"] = output.evidence_tier
    data["component_present"] = output.component_present
    data["supporting_document_index_entries"] = output.supporting_document_index_entries
    return ThreatFinding.model_validate(data)


def _merge_6c(finding: ThreatFinding, output: Any) -> ThreatFinding:
    data = finding.model_dump()
    data["finding_class"] = output.finding_class
    data["severity"] = output.severity
    data["exploitability_score"] = output.exploitability_score
    data["real_world_likelihood"] = output.real_world_likelihood
    data["business_impact"] = output.business_impact
    data["likelihood_score"] = output.likelihood_score
    data["impact_score"] = output.impact_score
    data["risk_quadrant"] = output.risk_quadrant
    data["composite_risk"] = output.composite_risk
    return ThreatFinding.model_validate(data)


def _merge_6d(finding: ThreatFinding, output: Any) -> ThreatFinding:
    data = finding.model_dump()
    data["validated"] = output.validated
    data["validator_notes"] = output.validator_notes
    data["conflicts"] = output.conflicts
    if output.evidence_tier is not None:
        data["evidence_tier"] = output.evidence_tier
    return ThreatFinding.model_validate(data)


def _merge_6e(finding: ThreatFinding, output: Any) -> ThreatFinding:
    data = finding.model_dump()
    data["mitigations"] = [m.model_dump() for m in output.mitigations]
    data["recommended_priority"] = output.recommended_priority
    data["recommended_owner_role"] = output.recommended_owner_role
    return ThreatFinding.model_validate(data)


def _merge_6g(finding: ThreatFinding, output: Any) -> ThreatFinding:
    """Apply ClassifierAgent output. Append-only — does not touch 6a–6e fields."""
    data = finding.model_dump()
    data["cwe_ids"] = list(output.cwe_ids)
    data["cwe_rationale"] = output.cwe_rationale
    data["classification_confidence"] = output.classification_confidence
    return ThreatFinding.model_validate(data)


def _merge_6i(finding: ThreatFinding, output: Any) -> ThreatFinding:
    """Apply ATTCKClassifierAgent output. Append-only — does not touch any
    earlier substep's fields. attack_tactics is left untouched here and only
    written by 6j after the technique ids pass validation."""
    data = finding.model_dump()
    data["attack_technique_ids"] = list(output.attack_technique_ids)
    data["attack_rationale"] = output.attack_rationale
    data["attack_confidence"] = output.attack_confidence
    return ThreatFinding.model_validate(data)


async def _run_classification_validation_loop(
    finding: ThreatFinding,
    store: ArtifactStore,
    artifact_rel: str,
    backend: AgentBackend,
    limiter: ConcurrencyLimiter,
) -> ThreatFinding:
    """Step 6h with bounded 6g retries.

    On rejection, 6g is re-run with the rejected ids fed back as a negative
    example. After _CLASSIFIER_MAX_RETRIES failures the finding is committed
    with empty cwe_ids and confidence=low, and 6h is marked complete so the
    pipeline does not loop forever. An empty result is an explicitly allowed
    outcome per the 6g prompt.
    """
    from agents.classifier import ClassifierAgent, ClassifierInput
    from agents.cwe_validator import validate_cwe_ids
    from contracts.threat_finding import ClassificationConfidence

    threat_id = finding.id

    while True:
        result = validate_cwe_ids(finding.cwe_ids)

        if result.valid:
            data = finding.model_dump()
            data["cwe_validated"] = True
            data["cwe_validation_errors"] = []
            completed = list(data["completed_substeps"])
            if SubStep.step_6h not in completed:
                completed.append(SubStep.step_6h)
            data["completed_substeps"] = completed
            trail = list(data["agent_trail"])
            trail.append(SubStep.step_6h.value)
            data["agent_trail"] = trail
            finding = ThreatFinding.model_validate(data)
            store.write(artifact_rel, finding)
            logger.info(
                "deep_phase.6h_pass threat_id=%s cwe_ids=%s retries=%d",
                threat_id, finding.cwe_ids, finding.classifier_retries,
            )
            return finding

        # Invalid. Either retry 6g or give up with an empty committed result.
        logger.warning(
            "deep_phase.6h_reject threat_id=%s rejected=%s retries=%d",
            threat_id, result.rejected_ids, finding.classifier_retries,
        )

        if finding.classifier_retries >= _CLASSIFIER_MAX_RETRIES:
            data = finding.model_dump()
            data["cwe_ids"] = []
            data["cwe_rationale"] = "validation_failed_after_retries"
            data["classification_confidence"] = ClassificationConfidence.low
            data["cwe_validated"] = True
            data["cwe_validation_errors"] = result.rejected_ids
            completed = list(data["completed_substeps"])
            if SubStep.step_6h not in completed:
                completed.append(SubStep.step_6h)
            data["completed_substeps"] = completed
            trail = list(data["agent_trail"])
            trail.append(SubStep.step_6h.value)
            data["agent_trail"] = trail
            finding = ThreatFinding.model_validate(data)
            store.write(artifact_rel, finding)
            logger.warning(
                "deep_phase.6h_giveup threat_id=%s — committed empty cwe_ids", threat_id,
            )
            return finding

        # Re-run 6g with the rejected ids as a negative example.
        # Clear the prior 6g completion marker so a future resume re-derives state correctly.
        rejected_for_retry = list(result.rejected_ids)
        agent = ClassifierAgent(backend, limiter)
        inp = ClassifierInput(finding=finding, previous_rejected_ids=rejected_for_retry)
        output, _resp = await agent.run(inp)
        finding = _merge_6g(finding, output)

        data = finding.model_dump()
        data["classifier_retries"] = finding.classifier_retries + 1
        # Capture the rejection that triggered this retry so the artifact reflects
        # the most recent validator state. It will be cleared on the next success pass.
        data["cwe_validation_errors"] = rejected_for_retry
        data["cwe_validated"] = False
        finding = ThreatFinding.model_validate(data)
        store.write(artifact_rel, finding)
        logger.info(
            "deep_phase.6g_retry threat_id=%s attempt=%d new_cwe_ids=%s",
            threat_id, finding.classifier_retries, finding.cwe_ids,
        )


async def _run_attack_validation_loop(
    finding: ThreatFinding,
    store: ArtifactStore,
    artifact_rel: str,
    backend: AgentBackend,
    limiter: ConcurrencyLimiter,
) -> ThreatFinding:
    """Step 6j with bounded 6i retries — ATT&CK mirror of the CWE loop.

    Additional responsibility beyond the CWE version: derives the associated
    tactic ids from the technique→tactic mapping in techniques_all_50.json so
    the LLM never picks tactics directly.

    After _ATTCK_CLASSIFIER_MAX_RETRIES failures the finding is committed with
    empty attack_technique_ids and attack_confidence=low.
    """
    from agents.attack_classifier import ATTCKClassifierAgent, ATTCKClassifierInput
    from agents.attack_validator import validate_attack_technique_ids
    from contracts.threat_finding import ClassificationConfidence

    threat_id = finding.id

    while True:
        result = validate_attack_technique_ids(finding.attack_technique_ids)

        if result.valid:
            data = finding.model_dump()
            data["attack_validated"] = True
            data["attack_validation_errors"] = []
            data["attack_tactics"] = result.derived_tactics
            completed = list(data["completed_substeps"])
            if SubStep.step_6j not in completed:
                completed.append(SubStep.step_6j)
            data["completed_substeps"] = completed
            trail = list(data["agent_trail"])
            trail.append(SubStep.step_6j.value)
            data["agent_trail"] = trail
            finding = ThreatFinding.model_validate(data)
            store.write(artifact_rel, finding)
            logger.info(
                "deep_phase.6j_pass threat_id=%s technique_ids=%s tactics=%s retries=%d",
                threat_id, finding.attack_technique_ids, finding.attack_tactics,
                finding.attack_classifier_retries,
            )
            return finding

        logger.warning(
            "deep_phase.6j_reject threat_id=%s rejected=%s retries=%d",
            threat_id, result.rejected_ids, finding.attack_classifier_retries,
        )

        if finding.attack_classifier_retries >= _ATTCK_CLASSIFIER_MAX_RETRIES:
            data = finding.model_dump()
            data["attack_technique_ids"] = []
            data["attack_rationale"] = "validation_failed_after_retries"
            data["attack_confidence"] = ClassificationConfidence.low
            data["attack_validated"] = True
            data["attack_validation_errors"] = result.rejected_ids
            data["attack_tactics"] = []
            completed = list(data["completed_substeps"])
            if SubStep.step_6j not in completed:
                completed.append(SubStep.step_6j)
            data["completed_substeps"] = completed
            trail = list(data["agent_trail"])
            trail.append(SubStep.step_6j.value)
            data["agent_trail"] = trail
            finding = ThreatFinding.model_validate(data)
            store.write(artifact_rel, finding)
            logger.warning(
                "deep_phase.6j_giveup threat_id=%s — committed empty attack_technique_ids",
                threat_id,
            )
            return finding

        # Re-run 6i with rejected ids as a negative example.
        rejected_for_retry = list(result.rejected_ids)
        agent = ATTCKClassifierAgent(backend, limiter)
        inp = ATTCKClassifierInput(finding=finding, previous_rejected_ids=rejected_for_retry)
        output, _resp = await agent.run(inp)
        finding = _merge_6i(finding, output)

        data = finding.model_dump()
        data["attack_classifier_retries"] = finding.attack_classifier_retries + 1
        data["attack_validation_errors"] = rejected_for_retry
        data["attack_validated"] = False
        finding = ThreatFinding.model_validate(data)
        store.write(artifact_rel, finding)
        logger.info(
            "deep_phase.6i_retry threat_id=%s attempt=%d new_technique_ids=%s",
            threat_id, finding.attack_classifier_retries, finding.attack_technique_ids,
        )
