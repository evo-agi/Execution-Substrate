package app_test

import (
	"reflect"
	"strings"
	"testing"

	esconfig "execution-substrate/es/config"
)

// A run with the network reaches the endpoint of its lane and nothing else, so
// none can log in at Vault. The proof that a run's identity opens its secrets
// rests until an owner can grant a run secrets. Then it has to come back in the
// form that the grant has. As it was before it is in commit
// a9710ae97d969d66020578f65f279376cceb2048, in the file of this test:
// TestSubmitFlowUsesPlatformOwnedIdentityForVaultLoginAndSecretRead.
func TestTheProofOfVaultSecretsRestsOnlyWhileNoGrantNamesSecrets(t *testing.T) {
	for _, field := range settingsIn(reflect.TypeFor[esconfig.AdmissionPolicyConfig](), "admission_policy") {
		if strings.Contains(strings.ToLower(field[strings.LastIndex(field, ".")+1:]), "secret") {
			t.Errorf("an owner can set %s: prove with a run that it gets the secrets that it is granted and no others, in place of this test", field)
		}
	}
}

// settingsIn returns the path of each setting in a type, as es.json spells it.
func settingsIn(of reflect.Type, path string) []string {
	for of.Kind() == reflect.Pointer || of.Kind() == reflect.Slice || of.Kind() == reflect.Map {
		of = of.Elem()
	}
	if of.Kind() != reflect.Struct {
		return []string{path}
	}
	var paths []string
	for i := range of.NumField() {
		name, _, _ := strings.Cut(of.Field(i).Tag.Get("json"), ",")
		paths = append(paths, settingsIn(of.Field(i).Type, path+"."+name)...)
	}
	return paths
}

func TestSettingsInFindsASettingAtEveryDepth(t *testing.T) {
	type grant struct {
		Secrets []string `json:"secrets,omitempty"`
	}
	type policy struct {
		Grants *struct {
			Rules []grant `json:"rules"`
		} `json:"grants"`
	}
	if got, want := settingsIn(reflect.TypeFor[policy](), "policy"), []string{"policy.grants.rules.secrets"}; !reflect.DeepEqual(got, want) {
		t.Errorf("settings = %q, want %q", got, want)
	}
	if got := settingsIn(reflect.TypeFor[esconfig.AdmissionPolicyConfig](), "admission_policy"); !strings.Contains(strings.Join(got, " "), "admission_policy.workload_grants.rules.egress_lane") {
		t.Errorf("settings = %q, want the lane of a grant among them", got)
	}
}
