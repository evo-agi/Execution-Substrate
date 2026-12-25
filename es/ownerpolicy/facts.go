package ownerpolicy

// FactsSchema is the Cedar schema of the facts ES gives the rules. Cedar's own
// tools read it too. It is printed whole in
// .docs/execution_lifecycle/contracts.md, section 5D.
const FactsSchema = `// What ES tells the owner's rules about a run, and what it asks them.
//
// ES checks every rule against this schema before it uses one, so a rule that
// names a fact ES does not give is refused when it is signed and when it is
// installed. ES asks one question for each effect a run would have. A rule
// that says nothing about an effect never permits it.
namespace ES {
  // Who asks ES for a run, as ES authenticated it, or who published a package,
  // as AGS authenticated it. Its id is its SPIFFE ID, so the two can be
  // compared.
  entity Caller;

  // An artifact. Its id is the artifact digest, sha256: and 64 lowercase
  // hexadecimal digits. The rest comes from the artifact's evidence, and ES has
  // verified the signature of that evidence before it asks.
  entity Package = {
    artifact_type: String,
    publisher: Caller,
  };

  // May this caller run this package? Asked for every run.
  //
  // cpu_mhz and memory_mb are what the run gets, also when the request leaves
  // them out. timeout_seconds is there only when the run has a time limit: a
  // run without one runs until it ends or is cancelled.
  action run appliesTo {
    principal: Caller,
    resource: Package,
    context: {
      runtime_profile: String,
      cpu_mhz: Long,
      memory_mb: Long,
      timeout_seconds?: Long,
    },
  };

  // May that run use the network, through this egress lane? Asked only for a
  // run that gets a network.
  action use_network appliesTo {
    principal: Caller,
    resource: Package,
    context: {
      runtime_profile: String,
      cpu_mhz: Long,
      memory_mb: Long,
      timeout_seconds?: Long,
      egress_lane: String,
    },
  };

  // May that run read this package, mounted at target_path? Asked once for
  // each mount. The resource is the mounted package, and context.package is
  // the package that runs. A mount is always read-only.
  action mount appliesTo {
    principal: Caller,
    resource: Package,
    context: {
      runtime_profile: String,
      cpu_mhz: Long,
      memory_mb: Long,
      timeout_seconds?: Long,
      package: Package,
      target_path: String,
    },
  };
}
`
