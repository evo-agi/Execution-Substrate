package ownerpolicy

import (
	"strings"
	"testing"

	"github.com/cedar-policy/cedar-go/types"
	cedarast "github.com/cedar-policy/cedar-go/x/exp/ast"
	"github.com/cedar-policy/cedar-go/x/exp/schema/resolved"
)

// ruleFor is the text of a rule called a for actions, with ending after its
// scope.
func ruleFor(ending string, actions ...string) string {
	named := make([]string, 0, len(actions))
	for _, action := range actions {
		named = append(named, `ES::Action::"`+action+`"`)
	}
	return `@id("a") permit (principal, action in [` + strings.Join(named, ", ") + `], resource) ` + ending + `;`
}

func requireRefused(t *testing.T, name, text, want string) {
	t.Helper()
	want = "rule a does not fit the facts ES gives: " + want
	if rules, err := LoadRules(text); err == nil || rules != nil || err.Error() != want {
		t.Errorf("%s: %v, want %s", name, err, want)
	}
}

const runFacts = "cpu, memory_mb, runtime_profile, timeout_seconds"

// A question about a name that ES never gives is refused. Cedar would answer
// it with a no for every run, so behind "unless" the rule would permit what it
// was written to refuse.
func TestLoadRulesRefusesAQuestionAboutANameESNeverGives(t *testing.T) {
	for _, c := range []struct{ name, condition, want string }{
		{"a misspelled fact", `context has timeout && context.timeout > 3600`, `for run, context has no "timeout": it has ` + runFacts},
		{"a misspelled fact before the right one", `context has timeout && context.timeout_seconds > 3600`, `for run, context has no "timeout": it has ` + runFacts},
		{"a fact of another effect", `context has egress_lane && context.egress_lane == "a"`, `for run, context has no "egress_lane": it has ` + runFacts},
		{"a fact with a line break in its name", `context has "a\nb"`, `for run, context has no "a\nb": it has ` + runFacts},
		{"a misspelled attribute", `resource has publisher_id && resource.publisher_id == "guest"`, `ES::Package has no "publisher_id": it has artifact_type, publisher, signer_key_id`},
		{"an attribute of a caller", `principal has department`, `ES::Caller has no "department": it has no facts`},
		{"an attribute of an action", `action has name`, `ES::Action has no "name": it has no facts`},
		{"a tag", `resource.hasTag("guest")`, `it asks for a tag, and ES gives none`},
		{"a tag behind a no", `false && resource.getTag("guest") == "a"`, `it asks for a tag, and ES gives none`},
		{"a misspelled type", `principal is ES::Callr`, `it asks for the type ES::Callr where ES::Caller stands, and the answer is always no`},
		{"a misspelled type of actions", `action is ES::Actoin`, `it asks for the type ES::Actoin where ES::Action stands, and the answer is always no`},
		{"the type of something else", `resource is ES::Caller`, `it asks for the type ES::Caller where ES::Package stands, and the answer is always no`},
		{"the type of something else, in one", `resource is ES::Caller in ES::Caller::"a"`, `it asks for the type ES::Caller where ES::Package stands, and the answer is always no`},
		{"an action the rule does not name", `action == ES::Action::"mount"`, `it asks about ES::Action::"mount", which is not one of its actions`},
	} {
		requireRefused(t, c.name, ruleFor("unless { "+c.condition+" }", "run"), c.want)
		requireRefused(t, c.name+", in the second condition", ruleFor("when { true } when { !("+c.condition+") }", "run"), c.want)
	}
	requireRefused(t, "a misspelled fact in a rule for one action",
		`@id("a") permit (principal, action == ES::Action::"run", resource) unless { context has timeout && context.timeout > 3600 };`, `for run, context has no "timeout": it has `+runFacts)
	requireRefused(t, "a fact that neither action has", ruleFor(`unless { context has target_path }`, "run", "use_network"),
		`for run and use_network, context has no "target_path": it has cpu, egress_lane, memory_mb, runtime_profile, timeout_seconds`)
	requireRefused(t, "a misspelled attribute of the package that runs", ruleFor(`unless { context.package has publsher }`, "mount"),
		`ES::Package has no "publsher": it has artifact_type, publisher, signer_key_id`)
}

// ES gives Cedar the facts of the two packages of a request. About any other,
// Cedar answers "has" with a no as well, although the name is right.
func TestLoadRulesRefusesAFactOfAPackageOutsideTheRequest(t *testing.T) {
	for _, condition := range []string{
		`ES::Package::"sha256:0b" has publisher && resource.publisher == ES::Package::"sha256:0b".publisher`,
		`resource.publisher == ES::Package::"sha256:0b".publisher`,
		`false && ES::Package::"sha256:0b" has publisher`,
		`(if context.cpu > 1 then ES::Package::"sha256:0b" else resource) has publisher`,
		`(if context.cpu > 1 then resource else context.package).publisher == "a"`,
	} {
		requireRefused(t, condition, ruleFor("unless { "+condition+" }", "mount"),
			`it asks for the "publisher" of a package that is neither resource nor context.package, and ES gives facts about those two only`)
	}
}

// A fact that a later schema adds is no package of the request by its type or
// its name alone.
func TestOnlyResourceAndContextPackageArePackagesOfTheRequest(t *testing.T) {
	for _, c := range []struct {
		name string
		part cedarast.Node
		want bool
	}{
		{"resource", cedarast.Resource(), true},
		{"context.package", cedarast.Context().Access("package"), true},
		{"another fact of context", cedarast.Context().Access("parent"), false},
		{"a package of a package", cedarast.Resource().Access("package"), false},
		{"principal", cedarast.Principal(), false},
		{"a package written out", cedarast.EntityUID(packageType, "sha256:0b"), false},
	} {
		if got := isPackageOfTheRequest(c.part.AsIsNode()); got != c.want {
			t.Errorf("%s: %t, want %t", c.name, got, c.want)
		}
	}
}

// ES finds such a name wherever it stands in a rule, also where Cedar's
// validation does not look: behind a part that is always false.
func TestLoadRulesChecksTheNamesInEveryPartOfARule(t *testing.T) {
	for _, form := range []string{
		`X == 1`, `1 == X`, `X != 1`, `1 != X`, `X < 1`, `1 < X`, `X <= 1`, `1 <= X`, `X > 1`, `1 > X`, `X >= 1`, `1 >= X`,
		`X + 1 == 2`, `1 + X == 2`, `X - 1 == 2`, `1 - X == 2`, `X * 1 == 2`, `1 * X == 2`, `-X == 1`, `X like "a*"`, `!X`,
		`X && true`, `true && X`, `X || true`, `true || X`,
		`if X then true else true`, `if true then X else true`, `if true then true else X`,
		`[X].contains(1)`, `[1].contains(X)`, `[1, X].contains(1)`, `[X].containsAll([1])`, `[1].containsAll([X])`, `[X].containsAny([1])`, `[1].containsAny([X])`,
		`decimal("1.0").lessThan(X)`, `X.lessThan(decimal("1.0"))`,
		`X.publisher == "a"`, `X has publisher`, `X is ES::Package`, `X is ES::Package in resource`, `resource is ES::Package in X`,
		`X in resource`, `resource in X`, `resource in [X]`,
	} {
		requireRefused(t, form, ruleFor("unless { false && ("+strings.ReplaceAll(form, "X", "context.typo")+") }", "run"), `for run, context has no "typo": it has `+runFacts)
	}
}

// Behind a part that is always false too, only like is compared with like.
func TestLoadRulesRefusesAMixOfCallersPackagesActionsAndValues(t *testing.T) {
	uses := func(got, want string) string { return "it uses " + got + " where only " + want + " can stand" }
	for condition, want := range map[string]string{
		`principal == resource`:                                          uses("ES::Package", "ES::Caller"),
		`resource != ES::Caller::"a"`:                                    uses("ES::Caller", "ES::Package"),
		`action == principal`:                                            uses("ES::Caller", "ES::Action"),
		`resource == "sha256:00"`:                                        uses("a value", "ES::Package"),
		`context.cpu == resource`:                                        uses("ES::Package", "a value"),
		`principal in resource`:                                          uses("ES::Package", "ES::Caller"),
		`principal in [ES::Package::"a"]`:                                uses("a set of ES::Package", "ES::Caller"),
		`principal is ES::Caller in ES::Package::"a"`:                    uses("ES::Package", "ES::Caller"),
		`principal is ES::Caller in [ES::Package::"a"]`:                  uses("a set of ES::Package", "ES::Caller"),
		`[principal] == [resource]`:                                      uses("a set of ES::Package", "a set of ES::Caller"),
		`[principal, resource].contains(principal)`:                      uses("ES::Package", "ES::Caller"),
		`[principal].contains(resource)`:                                 uses("a set of ES::Caller", "a set of ES::Package"),
		`["a"].contains(resource)`:                                       uses("a value", "a set of ES::Package"),
		`[principal].containsAll([resource])`:                            uses("a set of ES::Package", "a set of ES::Caller"),
		`[principal].containsAny([resource])`:                            uses("a set of ES::Package", "a set of ES::Caller"),
		`(if context.cpu > 1 then principal else resource) == principal`: uses("ES::Package", "ES::Caller"),
		`if principal then true else true`:                               uses("ES::Caller", "a value"),
		`principal || true`:                                              uses("ES::Caller", "a value"),
		`!resource`:                                                      uses("ES::Package", "a value"),
		`context == context`:                                             `it uses context as a whole: name one fact of it, as in context.cpu`,
		`(if true then context else context) has cpu`:                    `it uses context as a whole: name one fact of it, as in context.cpu`,
		`{typo: 1} has typo`:                                             `it uses a form of Cedar that ES does not take (Record)`,
		`[].contains(1)`:                                                 `it has an empty set, which Cedar does not take in a rule`,
		`[1].isEmpty()`:                                                  `it uses a form of Cedar that ES does not take (IsEmpty)`,
	} {
		requireRefused(t, condition, ruleFor("unless { false && ("+condition+") }", "run"), want)
	}
}

// What the checks above leave is what an owner needs: these load, and decide
// as they read.
func TestLoadRulesTakesEachFormOfCedarItKnows(t *testing.T) {
	run := Run{
		Caller:         "spiffe://example.test/operator/alice",
		Package:        Package{Digest: "sha256:01", ArtifactType: "static-script", Publisher: "one", SignerKeyID: "key-one"},
		RuntimeProfile: "operator-static-script/v1", CPU: 100, MemoryMB: 256, TimeoutSeconds: 600,
	}
	mounted := Package{Digest: "sha256:02", ArtifactType: "source-tree", Publisher: "two", SignerKeyID: "key-two"}
	for condition, want := range map[string]bool{
		`context has timeout_seconds && context.timeout_seconds <= 600`:                                  true,
		`context has timeout_seconds && context.timeout_seconds < 600`:                                   false,
		`context has target_path && context.target_path like "/work*"`:                                   true,
		`!(context has timeout_seconds) || context has timeout_seconds && context.timeout_seconds > 600`: false,
		`resource has publisher && resource.publisher != "one"`:                                          true,
		`context has package && context.package.publisher == "one"`:                                      true,
		`context has package && context.package has publisher && context.package.publisher == "two"`:     false,
		`resource == ES::Package::"sha256:02" && resource != ES::Package::"sha256:0b"`:                   true,
		`context has package && context.package != resource && context.package is ES::Package`:           true,
		`principal is ES::Caller && resource is ES::Package && action is ES::Action`:                     true,
		`principal is ES::Caller in ES::Caller::"spiffe://example.test/operator/alice"`:                  true,
		`principal is ES::Caller in [ES::Caller::"a", ES::Caller::"b"]`:                                  false,
		`principal in [ES::Caller::"a", ES::Caller::"spiffe://example.test/operator/alice"]`:             true,
		`principal in ES::Caller::"a"`:                                                                   false,
		`action == ES::Action::"mount"`:                                                                  true,
		`action in [ES::Action::"run"]`:                                                                  false,
		`[ES::Package::"sha256:01", ES::Package::"sha256:02"].contains(resource)`:                        true,
		`["one", "three"].contains(resource.publisher)`:                                                  false,
		`[1, 2].containsAll([2]) && [1, 2].containsAny([2, 3]) && [principal] == [principal]`:            true,
		`context.cpu + 1 == 101 && context.cpu - 1 == 99 && context.cpu * 2 == 200`:                      true,
		`-context.cpu == -100 && context.memory_mb >= 256`:                                               true,
		`(if context.cpu > 1000 then ES::Package::"a" else ES::Package::"sha256:02") == resource`:        true,
		`if context.cpu > 1000 then false else true`:                                                     true,
		`decimal("1.0").lessThan(decimal("2.0"))`:                                                        true,
		`false`: false,
	} {
		rules, err := LoadRules(ruleFor("when { "+condition+" }", "run", "mount"))
		if err != nil {
			t.Errorf("%s: %v", condition, err)
			continue
		}
		if permitted, err := rules.PermitMount(run, mounted, "/workspace"); (err == nil) != want || want != (len(permitted) == 1) {
			t.Errorf("%s: permitted by %q (%v), want a permit: %t", condition, permitted, err, want)
		}
	}
}

// The parser never makes a set or a record of constants into one value. If it
// did, a caller or a package in it would go unseen, so ES would refuse it.
func TestCheckNamesRefusesAConstantItCannotLookInto(t *testing.T) {
	inside := cedarast.Value(types.NewSet(types.NewEntityUID(packageType, "a")))
	rule := cedarast.Permit().When(inside.Contains(cedarast.Principal()))
	if err := checkNames(rule, nil); err == nil || !strings.HasPrefix(err.Error(), "it uses a form of Cedar that ES does not take (") {
		t.Fatalf("a set in one constant: %v", err)
	}
}

// checkNames reads the facts from the schema and relies on this about them.
func TestTheFactsAreWhatCheckNamesReliesOn(t *testing.T) {
	facts := factsSchema()
	kinds := map[types.String]resolved.IsType{}
	for id, action := range facts.Actions {
		if id.Type != actionType || len(action.AppliesTo.Principals) != 1 || action.AppliesTo.Principals[0] != callerType ||
			len(action.AppliesTo.Resources) != 1 || action.AppliesTo.Resources[0] != packageType {
			t.Errorf("%s is not asked for a caller and a package: %+v", id, action.AppliesTo)
		}
		for name, fact := range action.AppliesTo.Context {
			if known, ok := kinds[name]; ok && known != fact.Type {
				t.Errorf("%s is a %T for %s, and a %T for another action", name, fact.Type, id, known)
			}
			kinds[name] = fact.Type
		}
	}
	for name, entity := range facts.Entities {
		if name != callerType && name != packageType || entity.Tags != nil || len(entity.ParentTypes) != 0 || name != packageType && len(entity.Shape) != 0 {
			t.Errorf("checkNames does not know the entity type %s as it is: %+v", name, entity)
		}
		for attribute, fact := range entity.Shape {
			kinds["Package."+attribute] = fact.Type
		}
	}
	for name, fact := range kinds {
		switch fact.(type) {
		case resolved.EntityType:
			if name != "package" {
				t.Errorf("%s is an entity, and isPackageOfTheRequest does not know it", name)
			}
		case resolved.StringType, resolved.LongType:
		default:
			t.Errorf("%s is a %T, and kindOfFact would take it for a value", name, fact)
		}
	}
}
