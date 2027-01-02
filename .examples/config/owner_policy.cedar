// Rules for the owner policy of an ES: what it may run, for whom.
//
// Change them to your callers before you sign them. ES runs nothing that no
// rule permits. The facts a rule can use are in
// .docs/execution_lifecycle/contracts.md, section 5D, and how to sign and
// install a policy is in .docs/system_overview/configuration.md, "The owner
// policy".
//
// In these rules a caller runs only what it published. For the packages of
// another publisher, name that one:
// resource.publisher == ES::Caller::"spiffe://execution.internal/service/ci"

// The operator runs what the operator published, for at most an hour.
@id("operator-runs-own-packages")
permit (
  principal == ES::Caller::"spiffe://execution.internal/operator/local",
  action == ES::Action::"run",
  resource
) when {
  resource.publisher == principal &&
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
  resource.publisher == principal &&
  context.egress_lane == "unrestricted"
};

// And they may read other packages of the operator, mounted into the run.
@id("operator-runs-mount-own-packages")
permit (
  principal == ES::Caller::"spiffe://execution.internal/operator/local",
  action == ES::Action::"mount",
  resource
) when {
  resource.publisher == principal &&
  context.package.publisher == principal
};
