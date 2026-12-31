# Execution Substrate Config Examples

These files are templates only. They are not live runtime config, policy truth,
or proof evidence.

The signer keys in `ags*.json` and `egs.json` and the verification keys in
`es*.json` are known keys: their private seeds are one byte repeated, and AGS,
EGS and ES refuse them at startup. Give each host its own AGS and EGS keys with
`scripts/vault_setup.sh`, which makes them in the host's Vault and writes the
`secret_store` group for both configs. Put their public parts into the ES
`verification` group and the AGS key ID into the EGS
`runtime_trust.signer_policy.allowed_signers`
(`.docs/system_overview/configuration.md`, "Signing keys"). AGS and EGS also
refuse a config file that other users can read or write, so a copy for a real
host must be mode 0600, or 0640 for a group the service runs in.

Use `es.json`, the operator-only default, for successful, non-denying paths.

Use `es.configured_literal_policy_demo.json` only as the non-default full ES
config template for the harmless configured-literal admission-policy demo. It
sets `admission_policy.configured_static_script_literal_deny.mode` to
`enforce`, includes one safe entry ID, uses
`static_script_payload_text`, and carries a public inert replace-me literal.
Replace that placeholder only in the actual ES runtime config used for a
filmed or local demo. Do not put real/private filming marker values in this
repository.

Supported-local runs select the ES runtime config through `$ES_CONFIG`. Remote
Alpha/systemd hosts use `/etc/execution-substrate/es.json`.

The configured-literal demo is a prepare-denial template. It is not the default
success path, and it should not be copied into the default examples by inertia.
A client may receive and render ES admission outcomes, but it does not define,
configure, or supply ES admission-policy inputs.

This template is not OPA/Rego, a DSL, regex support, a policy bundle, an
external evaluator, request-supplied policy, CP-supplied policy, or broad
policy-engine support. The only supported input class for this policy is
`static_script_payload_text`.

`mags.json` is the template of MAGS, the Model Access Governance Service. ES
does not use MAGS yet. The file holds no vendor key: the operator puts the key
into the secret store (`.docs/system_overview/configuration.md`, "MAGS"). The
network of its scope, `10.0.0.0/24`, is a placeholder.
