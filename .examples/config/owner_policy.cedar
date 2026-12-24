// Rules for the owner policy of an ES: what it may run, for whom.
//
// Change them to your callers and publishers before you sign them. ES runs
// nothing that no rule permits. The facts a rule can use are in
// .docs/execution_lifecycle/contracts.md, section 5D, and how to sign and
// install a policy is in .docs/system_overview/configuration.md, "The owner
// policy".

// The operator runs what the operator published, for at most an hour.
@id("operator-runs-own-packages")
permit (
  principal == ES::Caller::"spiffe://execution.internal/operator/local",
  action == ES::Action::"run",
  resource
) when {
  resource.publisher == "spiffe://execution.internal/operator/local" &&
  context has timeout_seconds && context.timeout_seconds <= 3600
};

// The same runs may use the network, where a workload grant in es.json also
// gives them a lane.
@id("operator-runs-use-the-network")
permit (
  principal == ES::Caller::"spiffe://execution.internal/operator/local",
  action == ES::Action::"use_network",
  resource
) when {
  resource.publisher == "spiffe://execution.internal/operator/local" &&
  context.egress_lane == "unrestricted"
};

// And they may read other packages of the operator, mounted into the run.
@id("operator-runs-mount-own-packages")
permit (
  principal == ES::Caller::"spiffe://execution.internal/operator/local",
  action == ES::Action::"mount",
  resource
) when {
  resource.publisher == "spiffe://execution.internal/operator/local" &&
  context.package.publisher == "spiffe://execution.internal/operator/local"
};
