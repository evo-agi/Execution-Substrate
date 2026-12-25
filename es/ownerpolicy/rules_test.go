package ownerpolicy_test

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"execution-substrate/es/ownerpolicy"
	"execution-substrate/es/ownerpolicy/ownerpolicytest"
)

const operator = "spiffe://execution.internal/operator/alice"

func testRun() ownerpolicy.Run {
	return ownerpolicy.Run{
		Caller: operator,
		Package: ownerpolicy.Package{
			Digest: "sha256:" + strings.Repeat("1a", 32), ArtifactType: "static-script", Publisher: "spiffe://execution.internal/service/publisher-one",
		},
		RuntimeProfile: "operator-static-script/v1", CPU: 100, MemoryMB: 256, TimeoutSeconds: 600,
	}
}

func testMount() ownerpolicy.Package {
	return ownerpolicy.Package{Digest: "sha256:" + strings.Repeat("2b", 32), ArtifactType: "source-tree", Publisher: "spiffe://execution.internal/service/publisher-two"}
}

type permit func(rules *ownerpolicy.Rules, run ownerpolicy.Run) ([]string, error)

var questions = map[string]permit{
	"run": func(rules *ownerpolicy.Rules, run ownerpolicy.Run) ([]string, error) { return rules.PermitRun(run) },
	"use_network": func(rules *ownerpolicy.Rules, run ownerpolicy.Run) ([]string, error) {
		return rules.PermitNetwork(run, "unrestricted")
	},
	"mount": func(rules *ownerpolicy.Rules, run ownerpolicy.Run) ([]string, error) {
		return rules.PermitMount(run, testMount(), "/workspace/source")
	},
}

func requirePermitted(t *testing.T, name string, got []string, err error, want ...string) {
	t.Helper()
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%s: permitted by %q (%v), want %q", name, got, err, want)
	}
}

func requireNot(t *testing.T, name string, got []string, err, want error) {
	t.Helper()
	if len(got) != 0 || !errors.Is(err, want) {
		t.Fatalf("%s: permitted by %q (%v), want %v", name, got, err, want)
	}
}

// Nothing is permitted by default, and a rule permits only the effects it
// names: each effect needs its own yes.
func TestARulePermitsOnlyTheEffectsItNames(t *testing.T) {
	for name, ask := range questions {
		got, err := ask(ownerpolicytest.Rules(t, ""), testRun())
		requireNot(t, name+" under no rule", got, err, ownerpolicy.ErrNotPermitted)
		got, err = ask(nil, testRun())
		requireNot(t, name+" under no policy", got, err, ownerpolicy.ErrNotPermitted)
		got, err = ask(ownerpolicytest.Rules(t, ownerpolicytest.PermitEverything), testRun())
		requirePermitted(t, name+" under everything", got, err, "everything")
		for only := range questions {
			got, err := ask(ownerpolicytest.Rules(t, ownerpolicytest.Rule("only", "", only)), testRun())
			if only == name {
				requirePermitted(t, name, got, err, "only")
			} else {
				requireNot(t, name+" under a rule for "+only, got, err, ownerpolicy.ErrNotPermitted)
			}
		}
	}
}

// Each fact reaches the rules under its own name, with its own value.
func TestTheRulesSeeEachFactOfARun(t *testing.T) {
	run, mount := testRun(), testMount()
	packageFacts := func(entity string, p ownerpolicy.Package) []string {
		return []string{
			fmt.Sprintf(`%s == ES::Package::"%s"`, entity, p.Digest),
			fmt.Sprintf(`%s.artifact_type == "%s"`, entity, p.ArtifactType),
			fmt.Sprintf(`%s.publisher == ES::Caller::"%s"`, entity, p.Publisher),
		}
	}
	every := []string{
		`principal == ES::Caller::"` + operator + `"`,
		`context.runtime_profile == "operator-static-script/v1"`,
		`context.cpu_mhz == 100`,
		`context.memory_mb == 256`,
		`context has timeout_seconds && context.timeout_seconds == 600`,
	}
	facts := map[string][]string{
		"run":         slices.Concat(every, packageFacts("resource", run.Package)),
		"use_network": slices.Concat(every, packageFacts("resource", run.Package), []string{`context.egress_lane == "unrestricted"`}),
		"mount": slices.Concat(every, packageFacts("resource", mount), packageFacts("context.package", run.Package),
			[]string{`context.target_path == "/workspace/source"`}),
	}
	for name, ask := range questions {
		for _, fact := range facts[name] {
			got, err := ask(ownerpolicytest.Rules(t, ownerpolicytest.Rule("fact", fact, name)), run)
			requirePermitted(t, name+" when "+fact, got, err, "fact")
			got, err = ask(ownerpolicytest.Rules(t, ownerpolicytest.Rule("fact", "!("+fact+")", name)), run)
			requireNot(t, name+" when not "+fact, got, err, ownerpolicy.ErrNotPermitted)
		}
	}
}

// A run without a time limit has no timeout_seconds, so a rule that bounds the
// time cannot take it for a short one. A rule has to ask whether it is there.
func TestARunWithoutATimeLimitHasNoTimeoutFact(t *testing.T) {
	bounded := ownerpolicytest.Rules(t, ownerpolicytest.Rule("bounded", "context has timeout_seconds && context.timeout_seconds <= 600", "run", "use_network", "mount"))
	for name, ask := range questions {
		run := testRun()
		for _, seconds := range []int{1, 600} {
			run.TimeoutSeconds = seconds
			got, err := ask(bounded, run)
			requirePermitted(t, fmt.Sprintf("%s for %d seconds", name, seconds), got, err, "bounded")
		}
		run.TimeoutSeconds = 0
		got, err := ask(bounded, run)
		requireNot(t, name+" without a time limit", got, err, ownerpolicy.ErrNotPermitted)
	}
	if _, err := ownerpolicy.LoadRules(ownerpolicytest.Rule("careless", "context.timeout_seconds <= 600", "run")); err == nil || !strings.Contains(err.Error(), "rule careless does not fit the facts ES gives") {
		t.Fatalf("a rule that forgets it was loaded: %v", err)
	}
}

// A run whose caller ES did not authenticate is refused, whatever the rules.
func TestARunWithoutACallerIsNeverPermitted(t *testing.T) {
	rules := ownerpolicytest.Rules(t, ownerpolicytest.PermitEverything)
	for name, ask := range questions {
		run := testRun()
		run.Caller = ""
		got, err := ask(rules, run)
		requireNot(t, name, got, err, ownerpolicy.ErrNotPermitted)
	}
}

// One rule that fails refuses the run, though another permits it. Cedar alone
// would skip the failed rule and permit.
func TestAFailedRuleRefusesWhateverTheOthersPermit(t *testing.T) {
	overflow := ownerpolicytest.Rule("overflow", fmt.Sprintf("context.cpu_mhz + %d > 0", int64(math.MaxInt64)), "run", "use_network", "mount")
	alone, both := ownerpolicytest.Rules(t, overflow), ownerpolicytest.Rules(t, ownerpolicytest.PermitEverything+overflow)
	for name, ask := range questions {
		for _, rules := range []*ownerpolicy.Rules{alone, both} {
			got, err := ask(rules, testRun())
			requireNot(t, name, got, err, ownerpolicy.ErrRuleFailed)
			if errors.Is(err, ownerpolicy.ErrNotPermitted) || !strings.Contains(err.Error(), "overflow: ") || strings.Contains(err.Error(), "everything") {
				t.Fatalf("%s: the refusal %q does not name the failed rule alone", name, err)
			}
		}
		// The rule fails only where it is evaluated on these facts.
		run := testRun()
		run.CPU = 0
		got, err := ask(both, run)
		requirePermitted(t, name+" with 0 MHz", got, err, "everything", "overflow")
	}
}

// The refusal names every failed rule and why, in one order.
func TestEveryFailedRuleIsNamed(t *testing.T) {
	text, want := ownerpolicytest.PermitEverything, []string{}
	for _, id := range []string{"e", "a", "d", "b", "c"} {
		text += ownerpolicytest.Rule(id, fmt.Sprintf("context.cpu_mhz + %d > 0", int64(math.MaxInt64)), "run")
	}
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		want = append(want, id+": integer overflow while attempting to add `100` with `9223372036854775807`")
	}
	_, err := ownerpolicytest.Rules(t, text).PermitRun(testRun())
	if err == nil || err.Error() != "a rule of the owner policy failed: "+strings.Join(want, "; ") {
		t.Fatalf("the refusal is %v", err)
	}
}

// Every rule that permits is named, in one order.
func TestThePermittingRulesAreNamedInOrder(t *testing.T) {
	rules := ownerpolicytest.Rules(t, ownerpolicytest.Rule("b", "", "run")+ownerpolicytest.Rule("c", "context.cpu_mhz > 100", "run")+ownerpolicytest.Rule("a", "", "run", "mount")+ownerpolicytest.Rule("d", "", "mount"))
	for range 20 {
		got, err := rules.PermitRun(testRun())
		requirePermitted(t, "run", got, err, "a", "b")
	}
	if rules.Count() != 4 {
		t.Fatalf("the policy counts %d rules", rules.Count())
	}
}

// Text from a request never becomes a rule: a value that looks like one is
// compared as a value.
func TestAValueIsNeverReadAsARule(t *testing.T) {
	rules := ownerpolicytest.Rules(t, ownerpolicytest.Rule("lane", `context.egress_lane == "model"`, "use_network"))
	run := testRun()
	run.Caller = `x" || true || principal == ES::Caller::"x`
	run.Package.Publisher = `"; permit (principal, action, resource);`
	got, err := rules.PermitNetwork(run, `model" || "a" == "a`)
	requireNot(t, "use_network", got, err, ownerpolicy.ErrNotPermitted)
	got, err = rules.PermitNetwork(run, "model")
	requirePermitted(t, "use_network", got, err, "lane")
}

// What the owner reads in a rule is what Cedar reads. A code for a plain
// character would hide it, wherever a string stands.
func TestLoadRulesRefusesACodeForAPlainCharacter(t *testing.T) {
	const refused = `line %d of the rules writes a character as a code that ES does not take: write it as itself, and only one outside plain ASCII as a code such as \u{e9}`
	inARule := func(code string) map[string]string {
		return map[string]string{
			"a value":               "// a\n" + ownerpolicytest.Rule("a", `context.runtime_profile != "a`+code+`"`, "run"),
			"a pattern":             "// a\n" + ownerpolicytest.Rule("a", `context.runtime_profile like "a`+code+`"`, "run"),
			"a pattern with a star": "// a\n" + ownerpolicytest.Rule("a", `context.runtime_profile like "*\\`+code+`\*"`, "run"),
			"an id":                 "// a\n" + ownerpolicytest.Rule("a", `principal != ES::Caller::"spiffe://execution.internal/user/`+code+`"`, "run"),
			"the name of a rule":    "// a\n" + ownerpolicytest.Rule("a"+code, "", "run"),
			"a note":                "// a\n" + `@note("` + code + `")` + ownerpolicytest.Rule("a", "", "run"),
			"the name of a fact":    "// a\n" + ownerpolicytest.Rule("a", `context["`+code+`"] == 1`, "run"),
		}
	}
	require := func(code string) {
		t.Helper()
		for place, rules := range inARule(code) {
			before, _, _ := strings.Cut(rules, code)
			want := fmt.Sprintf(refused, 1+strings.Count(before, "\n"))
			if _, err := ownerpolicy.LoadRules(rules); err == nil || err.Error() != want {
				t.Errorf("%s in %s: %v, want %s", code, place, err, want)
			}
		}
	}
	for c := range rune(0x80) {
		for _, form := range []string{`\x%02x`, `\x%02X`, `\u{%x}`, `\u{%X}`, `\u{%06x}`} {
			require(fmt.Sprintf(form, c))
		}
	}
	for _, code := range []string{
		`\u{2_a}`, `\u{0_2_a_}`, `\u{2a_}`, `\u{e_9}`, `\u{e9_}`, `\u{_e9}`, `\u{+e9}`, `\u{}`, `\u{0}`, `\u{e9`, `\ue9`, `\u2a`, `\xe9`,
	} {
		require(code)
	}
	for c := ' '; c <= '~'; c++ {
		if !strings.ContainsRune(`"\*'nrt0`, c) {
			require(`\` + string(c))
		}
	}

	// Each code that ES takes stands for what it says.
	for _, c := range []struct{ code, want string }{
		{`\"`, `"`}, {`\\`, `\`}, {`\\x2a`, `\x2a`}, {`\\u{2a}`, `\u{2a}`}, {`\'`, `'`}, {`\n`, "\n"}, {`\r`, "\r"}, {`\t`, "\t"}, {`\0`, "\x00"},
		{`\u{80}`, "\u0080"}, {`\u{e9}`, "\u00e9"}, {`\u{E9}`, "\u00e9"}, {`\u{0000e9}`, "\u00e9"}, {`\u{10ffff}`, "\U0010ffff"},
	} {
		run := testRun()
		run.RuntimeProfile = "a" + c.want
		for _, condition := range []string{`context.runtime_profile == "a` + c.code + `"`, `context.runtime_profile like "a` + c.code + `"`, `context.runtime_profile like "*` + c.code + `"`} {
			got, err := ownerpolicytest.Rules(t, ownerpolicytest.Rule("a", condition, "run")).PermitRun(run)
			requirePermitted(t, condition, got, err, "a")
		}
	}
	star := ownerpolicytest.Rules(t, ownerpolicytest.Rule("a", `context.runtime_profile like "a\*"`, "run"))
	for profile, want := range map[string]error{"a*": nil, "ab": ownerpolicy.ErrNotPermitted, "a": ownerpolicy.ErrNotPermitted} {
		run := testRun()
		run.RuntimeProfile = profile
		if got, err := star.PermitRun(run); !errors.Is(err, want) || (err == nil) != (want == nil) {
			t.Errorf("%s: %v %v, want %v", profile, got, err, want)
		}
	}
	// A comment is no part of a rule.
	ownerpolicytest.Rules(t, `// \x2a and \u{2a}`+"\n"+ownerpolicytest.Rule("a", `context.runtime_profile != "//"`, "run")+`// \x2a`)
}

// LoadRules refuses each kind of rule that ES does not take, and says why.
func TestLoadRulesRefusesWhatESDoesNotTake(t *testing.T) {
	good := ownerpolicytest.Rule("good", "", "run")
	for _, c := range []struct{ name, rules, want string }{
		{"text that is not Cedar", "allow everything", "the rules are not Cedar"},
		{"a rule that stops halfway", good + "\n" + `@id("half") permit (principal,`, "the rules are not Cedar: parser error: parse error at <input>:4:31"},
		{"a template", `@id("t") permit (principal == ?principal, action == ES::Action::"run", resource);`, "the rules are not Cedar"},
		{"a rule without an id", good + `permit (principal, action == ES::Action::"run", resource);`, "rule 2, on line 3, needs its own @id"},
		{"an empty id", `@id("") permit (principal, action == ES::Action::"run", resource);`, "rule 1, on line 1, needs its own @id"},
		{"an id with a space", ownerpolicytest.Rule("two words", "", "run"), "needs its own @id"},
		{"an id with a capital", ownerpolicytest.Rule("Good", "", "run"), "needs its own @id"},
		{"an id with a later capital", ownerpolicytest.Rule("gooD", "", "run"), "needs its own @id"},
		{"an id that starts with a dot", ownerpolicytest.Rule(".good", "", "run"), "needs its own @id"},
		{"an id that starts with a dash", ownerpolicytest.Rule("-good", "", "run"), "needs its own @id"},
		{"an id that ends in a line break", ownerpolicytest.Rule(`good\n`, "", "run"), "needs its own @id"},
		{"a long id", ownerpolicytest.Rule(strings.Repeat("x", 65), "", "run"), "needs its own @id"},
		{"an id twice", good + good, "two rules have the id good"},
		{"a forbid", `@id("no") forbid (principal, action == ES::Action::"run", resource);`, "rule no is a forbid"},
		{"a rule for every action", `@id("all") permit (principal, action, resource);`, "rule all does not name what it permits"},
		{"a rule for actions in a group", `@id("in") permit (principal, action in ES::Action::"run", resource);`, "rule in does not name what it permits"},
		{"an action ES does not ask about", ownerpolicytest.Rule("new", "", "delete"), "rule new does not fit the facts ES gives"},
		{"an entity without its namespace", `@id("bare") permit (principal == Caller::"a", action == ES::Action::"run", resource);`, "rule bare does not fit the facts ES gives"},
		{"a fact ES does not give", ownerpolicytest.Rule("fact", `context.color == "red"`, "run"), "rule fact does not fit the facts ES gives: attribute `color` "},
		{"a fact of another effect", ownerpolicytest.Rule("fact", `context.egress_lane == "a"`, "run", "use_network"), "rule fact does not fit the facts ES gives"},
		{"a fact compared with another type", ownerpolicytest.Rule("type", `context.cpu_mhz == "100"`, "run"), "rule type does not fit the facts ES gives"},
		{"an attribute ES does not give", ownerpolicytest.Rule("attribute", `resource.name == "a"`, "run"), "rule attribute does not fit the facts ES gives"},
		{"a letter that looks like another", "// \u0430\n" + good, "line 1 of the rules has a character that is not plain ASCII"},
		{"a mark that turns the line around", good + "// \u202e", "line 3 of the rules has a character that is not plain ASCII"},
		{"a carriage return", "\r\n" + good, "line 1 of the rules has a character that is not plain ASCII"},
		{"a NUL", good + "\x00", "is not plain ASCII"},
		{"a DEL", good + "\x7f", "is not plain ASCII"},
		{"a comment that Cedar does not have", "// why\n/* why */\n" + good, "line 2 of the rules starts a comment with /*, which Cedar does not take: start each line of a comment with //"},
		{"such a comment in a rule", ownerpolicytest.Rule("in", `true /* && context.cpu_mhz < 5 */`, "run"), "of the rules starts a comment with /*"},
		{"such a comment after a string with slashes", ownerpolicytest.Rule("in", `context.runtime_profile != "spiffe://a" /* or b */`, "run"), "of the rules starts a comment with /*"},
		{"such a comment after a string with a quote", ownerpolicytest.Rule("in", `context.runtime_profile != "a\"" /* or b */`, "run"), "of the rules starts a comment with /*"},
		{"text over the limit", strings.Repeat(" ", ownerpolicy.MaxRulesBytes+1), "and ES takes at most 131072"},
	} {
		if rules, err := ownerpolicy.LoadRules(c.rules); err == nil || rules != nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "\n") {
			t.Fatalf("%s: %v %v, want %q on one line", c.name, rules, err, c.want)
		}
	}
	var many strings.Builder
	for i := range ownerpolicy.MaxRules {
		many.WriteString(ownerpolicytest.Rule(fmt.Sprintf("rule-%d", i), "", "run"))
	}
	if rules := ownerpolicytest.Rules(t, many.String()); rules.Count() != ownerpolicy.MaxRules {
		t.Fatalf("the most rules count %d", rules.Count())
	}
	if _, err := ownerpolicy.LoadRules(many.String() + good); err == nil || !strings.Contains(err.Error(), "the policy has 257 rules, and ES takes at most 256") {
		t.Fatalf("a rule too many: %v", err)
	}
	for name, rules := range map[string]string{
		"one action":       `@id("a") permit (principal, action == ES::Action::"run", resource);`,
		"a fact with ==":   `@id("a") permit (principal, action == ES::Action::"mount", resource) when { context.target_path == "/a" };`,
		"the longest id":   ownerpolicytest.Rule("0._-"+strings.Repeat("z", 60), "", "run"),
		"a tab":            "\t" + good,
		"a comment":        "// why\n" + good,
		"a tilde":          "// ~\n" + good,
		"a star after //":  "// /* why */\n" + good,
		"a star in a text": ownerpolicytest.Rule("s", `context.runtime_profile != "/*" && context.runtime_profile != "\"/*"`, "run"),
		"a Cedar escape":   ownerpolicytest.Rule("e", `context.runtime_profile == "caf\u{e9}"`, "run"),
		"the longest text": good + strings.Repeat(" ", ownerpolicy.MaxRulesBytes-len(good)),
	} {
		if _, err := ownerpolicy.LoadRules(rules); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	const form = `rule 1, on line 1, needs its own @id("...") of at most 64 lowercase letters, digits, dots, dashes and underscores, starting with a letter or a digit`
	if _, err := ownerpolicy.LoadRules(ownerpolicytest.Rule("Good", "", "run")); err == nil || err.Error() != form {
		t.Fatalf("an id with a capital: %v, want %s", err, form)
	}
}
