package admission

const (
	LogsMediaType = "text/plain; charset=utf-8"

	OutcomeHeaderSource                    = "Execution-Substrate-Outcome-Source"
	OutcomeHeaderObservation               = "Execution-Substrate-Outcome-Observation"
	OutcomeHeaderAccessClass               = "Execution-Substrate-Outcome-Access-Class"
	OutcomeHeaderProviderTerminalObserved  = "Execution-Substrate-Provider-Terminal-Observed"
	OutcomeHeaderLifecycleProjectionSource = "Execution-Substrate-Lifecycle-Projection-Source"
	OutcomeHeaderLifecycleProjectionRev    = "Execution-Substrate-Lifecycle-Projection-Revision"
	// LogsHeaderComplete says on every log whether it is complete (contracts.md
	// section 8).
	LogsHeaderComplete = "Execution-Substrate-Logs-Complete"
	// ResultHeaderWorkloadEnd says on every result how the run's workload
	// ended (contracts.md section 9).
	ResultHeaderWorkloadEnd = "Execution-Substrate-Workload-End"

	outcomeEvidenceSourceNomad                 = "nomad"
	outcomeEvidenceSourceRetainedResultStore   = "es_retained_result_store"
	outcomeObservationNomadJobProjection       = "nomad_job_projection"
	outcomeObservationNomadProjectedAllocation = "nomad_projected_allocation"
	outcomeObservationNomadTaskStateProjection = "nomad_task_state_projection"
	outcomeObservationNomadTaskStdout          = "nomad_task_stdout"
	outcomeObservationNomadStopAccepted        = "nomad_stop_request_accepted"
	outcomeObservationRetainedResultBundle     = "retained_result_bundle"
	outcomeAccessClassPlaintextStdout          = "plaintext_stdout"
	outcomeAccessClassOpaqueResultBundle       = "opaque_result_bundle"
)

func statusOutcomeEvidence(observation string, projection LifecycleProjection, terminalObserved bool) ExecutionOutcomeEvidence {
	projectionCopy := projection
	return ExecutionOutcomeEvidence{
		Source:                   outcomeEvidenceSourceNomad,
		Observation:              observation,
		LifecycleProjection:      &projectionCopy,
		ProviderTerminalObserved: boolPointer(terminalObserved),
	}
}

func logsOutcomeEvidence(terminalObserved bool) ExecutionOutcomeEvidence {
	return ExecutionOutcomeEvidence{
		Source:                   outcomeEvidenceSourceNomad,
		Observation:              outcomeObservationNomadTaskStdout,
		AccessClass:              outcomeAccessClassPlaintextStdout,
		ProviderTerminalObserved: boolPointer(terminalObserved),
	}
}

func cancelOutcomeEvidence() ExecutionOutcomeEvidence {
	return ExecutionOutcomeEvidence{
		Source:                   outcomeEvidenceSourceNomad,
		Observation:              outcomeObservationNomadStopAccepted,
		ProviderTerminalObserved: boolPointer(false),
	}
}

func retainedResultOutcomeEvidence() ExecutionOutcomeEvidence {
	return ExecutionOutcomeEvidence{
		Source:      outcomeEvidenceSourceRetainedResultStore,
		Observation: outcomeObservationRetainedResultBundle,
		AccessClass: outcomeAccessClassOpaqueResultBundle,
	}
}

func boolPointer(value bool) *bool {
	return &value
}
