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

`owner_policy.cedar` is a start for the rules of the owner policy, which says what
an ES may run. It is a template too: no config names it, and it does nothing until
the owner has changed it, signed it and installed it with `es policy`
(`.docs/system_overview/configuration.md`, "The owner policy"). A client may
receive and render ES admission outcomes, but it does not define, configure, or
supply rules.

Supported-local runs select the ES runtime config through `$ES_CONFIG`. Remote
Alpha/systemd hosts use `/etc/execution-substrate/es.json`.
