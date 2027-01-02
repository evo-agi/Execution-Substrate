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

const runFacts = "cpu_mhz, memory_mb, runtime_profile, timeout_seconds"

// Three packages and two callers as a rule writes them out.
const (
	digestOne   = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	digestTwo   = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	packageOne  = `ES::Package::"` + digestOne + `"`
	packageTwo  = `ES::Package::"` + digestTwo + `"`
	packageElse = `ES::Package::"sha256:0000000000000000000000000000000000000000000000000000000000000000"`
	idAlice     = "spiffe://execution.internal/operator/alice"
	idElse      = "spiffe://execution.internal/service/else"
	callerAlice = `ES::Caller::"` + idAlice + `"`
	callerElse  = `ES::Caller::"` + idElse + `"`
)

// A question about a name that ES never gives is refused. Cedar would answer
// it with a no for every run, so behind "unless" the rule would permit what it
// was written to refuse.
func TestLoadRulesRefusesAQuestionAboutANameESNeverGives(t *testing.T) {
	for _, c := range []struct{ name, condition, want string }{
		{"a misspelled fact", `context has timeout && context.timeout > 3600`, `for run, context has no "timeout": it has ` + runFacts},
		{"a misspelled fact that is always there", `context has memory && context.memory > 2048`, `for run, context has no "memory": it has ` + runFacts},
		{"a misspelled fact before the right one", `context has timeout && context.timeout_seconds > 3600`, `for run, context has no "timeout": it has ` + runFacts},
		{"a fact of another effect", `context has egress_lane && context.egress_lane == "a"`, `for run, context has no "egress_lane": it has ` + runFacts},
		{"a fact with a line break in its name", `context has "a\nb"`, `for run, context has no "a\nb": it has ` + runFacts},
		{"a misspelled attribute", `resource has publisher_id && resource.publisher_id == "guest"`, `ES::Package has no "publisher_id": it has artifact_type, publisher`},
		{"an attribute of a caller", `principal has department`, `ES::Caller has no "department": it has no facts`},
		{"an attribute of an action", `action has name`, `ES::Action has no "name": it has no facts`},
		{"a tag", `resource.hasTag("guest")`, `it asks for a tag, and ES gives none`},
		{"a tag behind a no", `false && resource.getTag("guest") == "a"`, `it asks for a tag, and ES gives none`},
		{"a misspelled type", `principal is ES::Callr`, `it asks for the type ES::Callr where ES::Caller stands, and the answer is always no`},
		{"a misspelled type of actions", `action is ES::Actoin`, `it asks for the type ES::Actoin where ES::Action stands, and the answer is always no`},
		{"the type of something else", `resource is ES::Caller`, `it asks for the type ES::Caller where ES::Package stands, and the answer is always no`},
		{"the type of something else, in one", `resource is ES::Caller in [` + callerElse + `]`, `it asks for the type ES::Caller where ES::Package stands, and the answer is always no`},
		{"an action the rule does not name", `action == ES::Action::"mount"`, `it asks about ES::Action::"mount", which is not one of its actions`},
	} {
		requireRefused(t, c.name, ruleFor("unless { "+c.condition+" }", "run"), c.want)
		requireRefused(t, c.name+", in the second condition", ruleFor("when { true } when { !("+c.condition+") }", "run"), c.want)
	}
	requireRefused(t, "a misspelled fact in a rule for one action",
		`@id("a") permit (principal, action == ES::Action::"run", resource) unless { context has timeout && context.timeout > 3600 };`, `for run, context has no "timeout": it has `+runFacts)
	requireRefused(t, "a fact that neither action has", ruleFor(`unless { context has target_path }`, "run", "use_network"),
		`for run and use_network, context has no "target_path": it has `+runFacts)
	requireRefused(t, "a misspelled fact in a rule for two actions", ruleFor(`unless { context has lane }`, "mount", "use_network"),
		`for mount and use_network, context has no "lane": it has `+runFacts)
	requireRefused(t, "a misspelled attribute of the package that runs", ruleFor(`unless { context.package has publsher }`, "mount"),
		`ES::Package has no "publsher": it has artifact_type, publisher`)
}

// For an action that does not have a fact, Cedar answers "has" with a no, and
// what depends on it is void for that action. So a rule may use a fact only
// when each of its actions has it.
func TestLoadRulesRefusesAFactThatOnlySomeOfTheActionsHave(t *testing.T) {
	for _, c := range []struct{ name, text, want string }{
		{"a mount's package", ruleFor(`unless { context has package && context.package.publisher == `+callerElse+` }`, "run", "mount"),
			`context.package is there only for mount: write a rule of its own for mount`},
		{"a mount's place", ruleFor(`unless { context has target_path && context.target_path like "/work*" }`, "mount", "run"),
			`context.target_path is there only for mount: write a rule of its own for mount`},
		{"the network's lane", ruleFor(`unless { context has egress_lane && context.egress_lane == "a" }`, "run", "use_network", "mount"),
			`context.egress_lane is there only for use_network: write a rule of its own for use_network`},
		{"behind a no", ruleFor(`when { false && context has target_path }`, "run", "mount"),
			`context.target_path is there only for mount: write a rule of its own for mount`},
	} {
		requireRefused(t, c.name, c.text, c.want)
	}

	facts := factsSchema()
	var actions []string
	names := map[types.String]bool{}
	for id, action := range facts.Actions {
		actions = append(actions, string(id.ID))
		for name := range action.AppliesTo.Context {
			names[name] = true
		}
	}
	for chosen := 1; chosen < 1<<len(actions); chosen++ {
		var rule []string
		for i, action := range actions {
			if chosen&(1<<i) != 0 {
				rule = append(rule, action)
			}
		}
		for name := range names {
			everyActionHasIt := true
			for _, action := range rule {
				_, has := facts.Actions[types.NewEntityUID(actionType, types.String(action))].AppliesTo.Context[name]
				everyActionHasIt = everyActionHasIt && has
			}
			if _, err := LoadRules(ruleFor("unless { context has "+string(name)+" }", rule...)); (err == nil) != everyActionHasIt {
				t.Errorf("context has %s in a rule for %q: %v, want a rule that loads: %t", name, rule, err, everyActionHasIt)
			}
		}
	}
}

// Cedar's parser refuses these too. isCodeESTakes does not rely on it.
func TestIsCodeESTakesNoCodeThatIsNone(t *testing.T) {
	for _, text := range []string{"", "u", "u{", "u{}", "u{e9 }", "u{100000000}", "u{ffffffffffffffffff}"} {
		if isCodeESTakes(text) {
			t.Errorf("ES takes \\%s", text)
		}
	}
}

// ES gives Cedar the facts of the two packages of a request. About any other,
// Cedar answers "has" with a no as well, although the name is right.
func TestLoadRulesRefusesAFactOfAPackageOutsideTheRequest(t *testing.T) {
	for _, condition := range []string{
		packageElse + ` has publisher && resource.publisher == ` + packageElse + `.publisher`,
		`resource.publisher == ` + packageElse + `.publisher`,
		`false && ` + packageElse + ` has publisher`,
		`(if context.cpu_mhz > 1 then ` + packageElse + ` else resource) has publisher`,
		`(if context.cpu_mhz > 1 then resource else context.package).publisher == principal`,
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
		{"a package written out", cedarast.EntityUID(packageType, digestOne), false},
	} {
		if got := isPackageOfTheRequest(c.part.AsIsNode()); got != c.want {
			t.Errorf("%s: %t, want %t", c.name, got, c.want)
		}
	}
}

// ES compares ids byte for byte. One in a form that ES never gives equals
// nothing, so behind "unless" the rule would permit what it names.
func TestLoadRulesRefusesAnIDThatESNeverGives(t *testing.T) {
	digits := strings.TrimPrefix(digestOne, "sha256:")
	noPackage := func(id string) string {
		return `it names ES::Package::"` + id + `", and no package has that id: write sha256: and 64 lowercase hexadecimal digits`
	}
	noCaller := func(id string) string {
		return `it names ES::Caller::"` + id + `", and no caller has that id: write the whole SPIFFE ID of a caller or a publisher, as in spiffe://execution.internal/user/alice`
	}
	refused := func(entity, variable, id, want string) {
		t.Helper()
		written := variable + ` == ` + entity + `::"` + id + `"`
		requireRefused(t, written, ruleFor("unless { "+written+" }", "run"), want)
		requireRefused(t, written+" behind a no", ruleFor("when { false && "+written+" }", "run"), want)
		scope := strings.Replace(ruleFor("", "run"), variable, written, 1)
		requireRefused(t, written+" before the conditions", scope, want)
	}
	for _, id := range []string{
		"sha256:" + strings.ToUpper(digits), "SHA256:" + digits, digits, "sha256:" + digits[1:], "sha256:" + digits + "0", digestOne + " ", " " + digestOne,
		"sha256:" + digits[1:] + "g", "sha512:" + digits, "sha256:", "",
	} {
		refused("ES::Package", "resource", id, noPackage(id))
	}
	for _, id := range []string{
		"user/alice", "alice", "spiffe://execution.internal/user/alice/", "spiffe://execution.internal/user/alice ", "SPIFFE://execution.internal/user/alice",
		"spiffe://execution.internal/user//alice", "spiffe://execution.internal/user/*", "spiffe://execution.internal/user", "spiffe://execution.internal",
		"spiffe://example.org/user/alice", "spiffe://execution.internal/workload/alice", "",
	} {
		refused("ES::Caller", "principal", id, noCaller(id))
	}
	requireRefused(t, "in a list", ruleFor(`unless { resource in [resource, ES::Package::"`+digits+`"] }`, "run"), noPackage(digits))
	requireRefused(t, "in a list after is", ruleFor(`unless { principal is ES::Caller in [`+callerElse+`, ES::Caller::"user/alice"] }`, "run"), noCaller("user/alice"))
	requireRefused(t, "a publisher", ruleFor(`unless { resource.publisher == ES::Caller::"service/ci" }`, "run"), noCaller("service/ci"))
	requireRefused(t, "a publisher behind a no", ruleFor(`when { false && context.package.publisher in [ES::Caller::"service/ci"] }`, "mount"), noCaller("service/ci"))
	for _, text := range []string{
		ruleFor(`unless { resource == `+packageOne+` || principal == `+callerElse+` }`, "run"),
		`@id("a") permit (principal == ` + callerAlice + `, action == ES::Action::"run", resource == ` + packageOne + `);`,
		`@id("a") permit (principal is ES::Caller, action == ES::Action::"run", resource is ES::Package);`,
	} {
		if _, err := LoadRules(text); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
}

// What stands before the conditions has the type that belongs there.
func TestLoadRulesRefusesTheTypeOfSomethingElseBeforeTheConditions(t *testing.T) {
	for _, scope := range []string{
		`principal == ` + packageOne + `, action == ES::Action::"run", resource`,
		`principal, action == ES::Action::"run", resource == ` + callerElse,
		`principal is ES::Package, action == ES::Action::"run", resource`,
		`principal is ES::Callr, action == ES::Action::"run", resource`,
		`principal, action == ES::Action::"run", resource is ES::Caller`,
	} {
		if _, err := LoadRules(`@id("a") permit (` + scope + `);`); err == nil || !strings.HasPrefix(err.Error(), "rule a does not fit the facts ES gives: ") {
			t.Errorf("%s: %v", scope, err)
		}
	}
}

// Cedar takes what stands after "in" for a group. ES gives no groups, so one
// caller there would be that caller alone, and not those below its path.
func TestLoadRulesRefusesInWithOneCallerPackageOrAction(t *testing.T) {
	const want = "it has one caller, package or action after in, and ES gives no groups: write == for that one, or, in a condition, in [...] with each one"
	for _, condition := range []string{
		`principal in ` + callerElse, `principal is ES::Caller in ` + callerElse, `resource in ` + packageOne, `resource is ES::Package in context.package`,
		`resource.publisher in ` + callerElse, `principal in resource.publisher`,
		`action in ES::Action::"mount"`, `principal in (if context.cpu_mhz > 1 then principal else ` + callerElse + `)`,
	} {
		requireRefused(t, condition, ruleFor("unless { "+condition+" }", "mount"), want)
		requireRefused(t, condition+" behind a no", ruleFor("when { false && "+condition+" }", "mount"), want)
	}
	for _, scope := range []string{
		`principal in ` + callerElse + `, action == ES::Action::"run", resource`,
		`principal is ES::Caller in ` + callerElse + `, action == ES::Action::"run", resource`,
		`principal, action == ES::Action::"run", resource in ` + packageOne,
		`principal, action == ES::Action::"run", resource is ES::Package in ` + packageOne,
	} {
		requireRefused(t, scope, `@id("a") permit (`+scope+`);`, want)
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
		`X.publisher == principal`, `X has publisher`, `X is ES::Package`, `X is ES::Package in [resource]`, `resource is ES::Package in X`,
		`X in [resource]`, `resource in X`, `resource in [X]`,
	} {
		requireRefused(t, form, ruleFor("unless { false && ("+strings.ReplaceAll(form, "X", "context.typo")+") }", "run"), `for run, context has no "typo": it has `+runFacts)
	}
}

// Behind a part that is always false too, only like is compared with like.
func TestLoadRulesRefusesAMixOfCallersPackagesActionsAndValues(t *testing.T) {
	uses := func(got, want string) string { return "it uses " + got + " where only " + want + " can stand" }
	for condition, want := range map[string]string{
		`principal == resource`:                                              uses("ES::Package", "ES::Caller"),
		`resource != ` + callerElse:                                          uses("ES::Caller", "ES::Package"),
		`action == principal`:                                                uses("ES::Caller", "ES::Action"),
		`resource == "sha256:00"`:                                            uses("a value", "ES::Package"),
		`context.cpu_mhz == resource`:                                        uses("ES::Package", "a value"),
		`principal in resource`:                                              uses("ES::Package", "a set of ES::Caller"),
		`resource.artifact_type in ["a"]`:                                    uses("a value", "a caller, a package or an action"),
		`resource.publisher in ["` + idElse + `"]`:                           uses("a value", "a set of ES::Caller"),
		`resource.publisher == "` + idElse + `"`:                             uses("a value", "ES::Caller"),
		`resource.publisher != resource`:                                     uses("ES::Package", "ES::Caller"),
		`resource.publisher like "spiffe://*"`:                               uses("ES::Caller", "a value"),
		`principal in [` + packageOne + `]`:                                  uses("a set of ES::Package", "a set of ES::Caller"),
		`principal is ES::Caller in ` + packageOne:                           uses("ES::Package", "a set of ES::Caller"),
		`principal is ES::Caller in [` + packageOne + `]`:                    uses("a set of ES::Package", "a set of ES::Caller"),
		`[principal] == [resource]`:                                          uses("a set of ES::Package", "a set of ES::Caller"),
		`[principal, resource].contains(principal)`:                          uses("ES::Package", "ES::Caller"),
		`[principal].contains(resource)`:                                     uses("a set of ES::Caller", "a set of ES::Package"),
		`["a"].contains(resource)`:                                           uses("a value", "a set of ES::Package"),
		`[principal].containsAll([resource])`:                                uses("a set of ES::Package", "a set of ES::Caller"),
		`[principal].containsAny([resource])`:                                uses("a set of ES::Package", "a set of ES::Caller"),
		`(if context.cpu_mhz > 1 then principal else resource) == principal`: uses("ES::Package", "ES::Caller"),
		`if principal then true else true`:                                   uses("ES::Caller", "a value"),
		`principal || true`:                                                  uses("ES::Caller", "a value"),
		`!resource`:                                                          uses("ES::Package", "a value"),
		`context == context`:                                                 `it uses context as a whole: name one fact of it, as in context.cpu_mhz`,
		`(if true then context else context) has cpu_mhz`:                    `it uses context as a whole: name one fact of it, as in context.cpu_mhz`,
		`{typo: 1} has typo`:                                                 `it uses a form of Cedar that ES does not take (Record)`,
		`[].contains(1)`:                                                     `it has an empty set, which Cedar does not take in a rule`,
		`[1].isEmpty()`:                                                      `it uses a form of Cedar that ES does not take (IsEmpty)`,
		`decimal("1.0").lessThan(decimal("2.0"))`:                            `it uses a form of Cedar that ES does not take (ExtensionCall)`,
		`ip("10.0.0.1").isInRange(ip("10.0.0.0/8"))`:                         `it uses a form of Cedar that ES does not take (ExtensionCall)`,
		`ip(context.runtime_profile).isLoopback()`:                           `it uses a form of Cedar that ES does not take (ExtensionCall)`,
		`datetime("2026-01-01") < datetime("2027-01-01")`:                    `it uses a form of Cedar that ES does not take (ExtensionCall)`,
	} {
		requireRefused(t, condition, ruleFor("unless { false && ("+condition+") }", "run"), want)
	}
}

// What the checks above leave is what an owner needs: these load, and decide
// as they read.
func TestLoadRulesTakesEachFormOfCedarItKnows(t *testing.T) {
	run := Run{
		Caller:         idAlice,
		Package:        Package{Digest: digestOne, ArtifactType: "static-script", Publisher: idAlice},
		RuntimeProfile: "operator-static-script/v1", CPU: 100, MemoryMB: 256, TimeoutSeconds: 600,
	}
	mounted := Package{Digest: digestTwo, ArtifactType: "source-tree", Publisher: idElse}
	forRunsAndMounts := map[string]bool{
		`context has timeout_seconds && context.timeout_seconds <= 600`:                                  true,
		`context has timeout_seconds && context.timeout_seconds < 600`:                                   false,
		`!(context has timeout_seconds) || context has timeout_seconds && context.timeout_seconds > 600`: false,
		`resource has publisher && resource.publisher != ` + callerAlice:                                 true,
		`resource.publisher == principal`:                                                                false,
		`resource.publisher != principal`:                                                                true,
		`resource.publisher in [` + callerElse + `]`:                                                     true,
		`resource.publisher in [` + callerAlice + `]`:                                                    false,
		`resource.publisher in [principal, ` + callerElse + `] && resource.publisher is ES::Caller`:      true,
		`resource == ` + packageTwo + ` && resource != ` + packageElse:                                   true,
		`principal is ES::Caller && resource is ES::Package && action is ES::Action`:                     true,
		`principal is ES::Caller in [` + callerAlice + `]`:                                               true,
		`principal is ES::Caller in [` + callerElse + `]`:                                                false,
		`principal in [` + callerElse + `, ` + callerAlice + `]`:                                         true,
		`principal in [` + callerElse + `]`:                                                              false,
		`action == ES::Action::"mount"`:                                                                  true,
		`action in [ES::Action::"run"]`:                                                                  false,
		`[` + packageOne + `, ` + packageTwo + `].contains(resource)`:                                    true,
		`["source-tree", "other"].contains(resource.artifact_type)`:                                      true,
		`[` + callerAlice + `, principal].contains(resource.publisher)`:                                  false,
		`[1, 2].containsAll([2]) && [1, 2].containsAny([2, 3]) && [principal] == [principal]`:            true,
		`context.cpu_mhz + 1 == 101 && context.cpu_mhz - 1 == 99 && context.cpu_mhz * 2 == 200`:          true,
		`-context.cpu_mhz == -100 && context.memory_mb >= 256`:                                           true,
		`(if context.cpu_mhz > 1000 then ` + packageElse + ` else ` + packageTwo + `) == resource`:       true,
		`if context.cpu_mhz > 1000 then false else true`:                                                 true,
		`false`: false,
	}
	forMounts := map[string]bool{
		`context has target_path && context.target_path like "/work*"`:                                       true,
		`context has package && context.package.publisher == ` + callerAlice:                                 true,
		`context has package && context.package has publisher && context.package.publisher == ` + callerElse: false,
		`context has package && context.package.publisher == principal`:                                      true,
		`context has package && resource.publisher == context.package.publisher`:                             false,
		`context has package && context.package != resource && context.package is ES::Package`:               true,
	}
	for _, rule := range []struct {
		actions    []string
		conditions map[string]bool
	}{{[]string{"run", "mount"}, forRunsAndMounts}, {[]string{"mount"}, forMounts}} {
		for condition, want := range rule.conditions {
			rules, err := LoadRules(ruleFor("when { "+condition+" }", rule.actions...))
			if err != nil {
				t.Errorf("%s: %v", condition, err)
				continue
			}
			if permitted, err := rules.PermitMount(run, mounted, "/workspace"); (err == nil) != want || want != (len(permitted) == 1) {
				t.Errorf("%s: permitted by %q (%v), want a permit: %t", condition, permitted, err, want)
			}
		}
	}
}

// The parser never makes a set or a record of constants into one value. If it
// did, a caller or a package in it would go unseen, so ES would refuse it.
func TestCheckNamesRefusesAConstantItCannotLookInto(t *testing.T) {
	inside := cedarast.Value(types.NewSet(types.NewEntityUID(packageType, digestOne)))
	rule := cedarast.Permit().When(inside.Contains(cedarast.Principal()))
	if err := checkNames(rule, nil); err == nil || !strings.HasPrefix(err.Error(), "it uses a form of Cedar that ES does not take (") {
		t.Fatalf("a set in one constant: %v", err)
	}
}

// Cedar's validation refuses a type that is not in the schema, and the parser
// takes no list after a caller. checkNames relies on neither.
func TestCheckNamesTakesOnlyWhatItLists(t *testing.T) {
	group := cedarast.EntityUID("ES::Group", "a")
	if err := checkNames(cedarast.Permit().When(group.Equal(group)), nil); err == nil || err.Error() != `it names ES::Group::"a", and ES has nothing of that type` {
		t.Errorf("a type ES does not have: %v", err)
	}
	if err := (ruleNames{}).scope(cedarast.ScopeTypeInSet{}); err == nil || err.Error() != "it uses a form of Cedar that ES does not take (ast.ScopeTypeInSet)" {
		t.Errorf("a list before the conditions: %v", err)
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
			if typed := types.EntityType(fact.(resolved.EntityType)); typed != callerType && (typed != packageType || name != "package") {
				t.Errorf("%s is a %s, and checkNames does not know it", name, typed)
			}
		case resolved.StringType, resolved.LongType:
		default:
			t.Errorf("%s is a %T, and kindOfFact would take it for a value", name, fact)
		}
	}
}
