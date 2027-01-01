package app

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"execution-substrate/es/config"
)

// TestTheConfiguredAddonsReachTheLookup fails when ES's configuration has a
// list of add-ons that nothing hands to the lookup: ES would read the list,
// look right, and refuse every add-on. Until that list exists, no add-on may
// ask, and there is nothing to hand over.
func TestTheConfiguredAddonsReachTheLookup(t *testing.T) {
	configured := false
	settings := reflect.TypeFor[config.Config]()
	for i := range settings.NumField() {
		name, _, _ := strings.Cut(settings.Field(i).Tag.Get("json"), ",")
		configured = configured || name == "addons"
	}
	source, err := os.ReadFile("app.go")
	if err != nil {
		t.Fatal(err)
	}
	if handedOver := strings.Contains(string(source), ".WithAddons("); configured != handedOver {
		t.Errorf("the configuration has the list addons: %v; app.go calls WithAddons of es/api: %v. Hand the name and the SPIFFE ID of each configured add-on over with it, and replace this test by one that asks a started ES as an add-on", configured, handedOver)
	}
}
