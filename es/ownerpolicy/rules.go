package ownerpolicy

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/types"
	cedarast "github.com/cedar-policy/cedar-go/x/exp/ast"
	"github.com/cedar-policy/cedar-go/x/exp/schema"
	"github.com/cedar-policy/cedar-go/x/exp/schema/resolved"
	"github.com/cedar-policy/cedar-go/x/exp/schema/validate"
)

const (
	// MaxRules is the most rules a policy may hold.
	MaxRules = 256
	// MaxRulesBytes is the longest text of rules.
	MaxRulesBytes = 128 << 10

	callerType  = cedar.EntityType("ES::Caller")
	packageType = cedar.EntityType("ES::Package")
	actionType  = cedar.EntityType("ES::Action")

	// EffectRun, EffectUseNetwork and EffectMount are what the rules can
	// permit: the actions of FactsSchema.
	EffectRun        = "run"
	EffectUseNetwork = "use_network"
	EffectMount      = "mount"

	ruleIDAnnotation = types.Ident("id")
)

var (
	// ErrNotPermitted: no rule permits what the run would do.
	ErrNotPermitted = errors.New("no rule of the owner policy permits it")
	// ErrRuleFailed: a rule could not be evaluated on this run. Whatever the
	// other rules say, the run is refused.
	ErrRuleFailed = errors.New("a rule of the owner policy failed")
)

// factsSchema is FactsSchema as Cedar reads it.
var factsSchema = sync.OnceValue(func() *resolved.Schema {
	var facts schema.Schema
	if err := facts.UnmarshalCedar([]byte(FactsSchema)); err != nil {
		panic(fmt.Sprintf("ownerpolicy: the schema of ES's facts: %v", err))
	}
	read, err := facts.Resolve()
	if err != nil {
		panic(fmt.Sprintf("ownerpolicy: the schema of ES's facts: %v", err))
	}
	return read
})

// factsValidator checks a rule against FactsSchema with Cedar's strict rules.
// cedar-go calls that package experimental. ES takes no rule on its word alone:
// it accepts names that ES never gives, which checkNames refuses. It is not
// optional either: it alone refuses context.cpu_mhz == "100", which Cedar would
// answer with a no.
var factsValidator = sync.OnceValue(func() *validate.Validator {
	return validate.New(factsSchema())
})

// Rules are the owner's Cedar rules, checked and ready to decide. They never
// change.
type Rules struct {
	set *cedar.PolicySet
}

// LoadRules checks the text of the owner's rules and compiles them. A text
// without a rule is valid and permits nothing.
//
// Every rule is a permit, has its own @id and names the actions it permits.
// ES refuses a forbid rather than evaluate it: rules only ever add
// permissions, so what one permits can be read from that rule alone, and
// what must never happen is a check in ES's code, not a rule. ES refuses a
// rule for every action, because it would also permit an effect that a later
// ES asks about.
func LoadRules(text string) (*Rules, error) {
	if err := checkRulesText(text); err != nil {
		return nil, err
	}
	policies, err := cedar.NewPolicyListFromBytes("rules", []byte(text))
	if err != nil {
		return nil, fmt.Errorf("the rules are not Cedar: %w", err)
	}
	if len(policies) > MaxRules {
		return nil, fmt.Errorf("the policy has %d rules, and ES takes at most %d", len(policies), MaxRules)
	}
	set := cedar.NewPolicySet()
	for i, policy := range policies {
		id := string(policy.Annotations()[ruleIDAnnotation])
		if !shortName.MatchString(id) {
			return nil, fmt.Errorf("rule %d, on line %d, needs its own @id(\"...\") of %s", i+1, policy.Position().Line, shortNameForm)
		}
		if policy.Effect() != cedar.Permit {
			return nil, fmt.Errorf("rule %s is a forbid: ES takes only permit rules, so remove what permits it instead", id)
		}
		rule := (*cedarast.Policy)(policy.AST())
		var actions []types.EntityUID
		switch scope := rule.Action.(type) {
		case cedarast.ScopeTypeEq:
			actions = []types.EntityUID{scope.Entity}
		case cedarast.ScopeTypeInSet:
			actions = scope.Entities
		default:
			return nil, fmt.Errorf("rule %s does not name what it permits: write action == ES::Action::\"run\", or action in [...] with each action", id)
		}
		err := factsValidator().Policy("", rule)
		if err == nil {
			err = checkNames(rule, actions)
		}
		if err != nil {
			return nil, fmt.Errorf("rule %s does not fit the facts ES gives: %s", id, strings.ReplaceAll(err.Error(), "\n", "; "))
		}
		if !set.Add(cedar.PolicyID(id), policy) {
			return nil, fmt.Errorf("two rules have the id %s", id)
		}
	}
	return &Rules{set: set}, nil
}

// checkRulesText takes only the characters a person sees as they are. In
// other text, what the owner reads before signing can differ from what Cedar
// parses: a letter that looks like another, a mark that turns the order of a
// line around, or a code for a plain character. It also takes no comment
// between /* and */. cedar-go skips one, and Cedar itself refuses it.
func checkRulesText(text string) error {
	if len(text) > MaxRulesBytes {
		return fmt.Errorf("the rules are %d bytes long, and ES takes at most %d", len(text), MaxRulesBytes)
	}
	for i, line := range strings.Split(text, "\n") {
		for _, c := range []byte(line) {
			if c != '\t' && (c < ' ' || c > '~') {
				return fmt.Errorf("line %d of the rules has a character that is not plain ASCII text: write it as a Cedar escape, such as \\u{e9}", i+1)
			}
		}
		if err := checkRulesLine(line); err != nil {
			return fmt.Errorf("line %d of the rules %w", i+1, err)
		}
	}
	return nil
}

// checkRulesLine refuses /* outside a string, and a code that ES does not
// take. It looks at one line because cedar-go takes no string with a line break
// in it. A backslash stands only in a string or in a comment after //.
func checkRulesLine(line string) error {
	quoted := false
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] == '\\':
			i++
			if !isCodeESTakes(line[i:]) {
				return errors.New(`writes a character as a code that ES does not take: write it as itself, and only one outside plain ASCII as a code such as \u{e9}`)
			}
		case line[i] == '"':
			quoted = !quoted
		case !quoted && strings.HasPrefix(line[i:], "//"):
			return nil
		case !quoted && strings.HasPrefix(line[i:], "/*"):
			return errors.New("starts a comment with /*, which Cedar does not take: start each line of a comment with //")
		}
	}
	return nil
}

// isCodeESTakes says whether text, which follows a backslash, starts with a
// code that ES takes: one of Cedar's codes of one character, or u{...} with the
// number of a character outside plain ASCII.
func isCodeESTakes(text string) bool {
	if number, ok := strings.CutPrefix(text, "u{"); ok {
		number, _, _ = strings.Cut(number, "}")
		character, err := strconv.ParseUint(number, 16, 32)
		return err == nil && character >= utf8.RuneSelf
	}
	return text != "" && strings.IndexByte(`"\*'nrt0`, text[0]) >= 0
}

// Count is how many rules there are.
func (r *Rules) Count() int {
	count := 0
	for range r.set.All() {
		count++
	}
	return count
}

// Package is an artifact as its verified evidence describes it.
type Package struct {
	Digest       string
	ArtifactType string
	Publisher    string
}

// Run is a run that a caller asks ES for, with the limits it gets.
type Run struct {
	// Caller is the SPIFFE ID of the caller ES authenticated. A run without
	// one is never permitted.
	Caller         string
	Package        Package
	RuntimeProfile string
	CPU            int
	MemoryMB       int
	// TimeoutSeconds is 0 for a run without a time limit.
	TimeoutSeconds int
}

// PermitRun says whether the rules permit the run, and returns the ids of the
// rules that do.
func (r *Rules) PermitRun(run Run) ([]string, error) {
	return r.permit(EffectRun, run, run.Package, run.facts())
}

// PermitNetwork says whether the rules permit the run to use the network
// through egressLane.
func (r *Rules) PermitNetwork(run Run, egressLane string) ([]string, error) {
	facts := run.facts()
	facts["egress_lane"] = cedar.String(egressLane)
	return r.permit(EffectUseNetwork, run, run.Package, facts)
}

// PermitMount says whether the rules permit the run to read mounted at
// targetPath.
func (r *Rules) PermitMount(run Run, mounted Package, targetPath string) ([]string, error) {
	facts := run.facts()
	facts["package"] = run.Package.uid()
	facts["target_path"] = cedar.String(targetPath)
	return r.permit(EffectMount, run, mounted, facts)
}

func (run Run) facts() cedar.RecordMap {
	facts := cedar.RecordMap{
		"runtime_profile": cedar.String(run.RuntimeProfile),
		"cpu_mhz":         cedar.Long(run.CPU),
		"memory_mb":       cedar.Long(run.MemoryMB),
	}
	if run.TimeoutSeconds > 0 {
		facts["timeout_seconds"] = cedar.Long(run.TimeoutSeconds)
	}
	return facts
}

func (p Package) uid() cedar.EntityUID {
	return cedar.NewEntityUID(packageType, cedar.String(p.Digest))
}

func (p Package) entity() cedar.Entity {
	return cedar.Entity{UID: p.uid(), Attributes: cedar.NewRecord(cedar.RecordMap{
		"artifact_type": cedar.String(p.ArtifactType),
		"publisher":     cedar.NewEntityUID(callerType, cedar.String(p.Publisher)),
	})}
}

// question builds what ES asks Cedar.
func question(action cedar.String, run Run, resource Package, facts cedar.RecordMap) (cedar.Request, cedar.EntityMap) {
	request := cedar.Request{
		Principal: cedar.NewEntityUID(callerType, cedar.String(run.Caller)),
		Action:    cedar.NewEntityUID(actionType, action),
		Resource:  resource.uid(),
		Context:   cedar.NewRecord(facts),
	}
	entities := cedar.EntityMap{
		run.Package.uid(): run.Package.entity(),
		resource.uid():    resource.entity(),
	}
	return request, entities
}

// permit asks the rules one question. Cedar skips a rule that fails and
// decides by the others. ES does not: a rule that failed says that the owner
// meant something ES could not work out, so it refuses whatever the others
// permit.
func (r *Rules) permit(action cedar.String, run Run, resource Package, facts cedar.RecordMap) ([]string, error) {
	if r == nil || run.Caller == "" {
		return nil, ErrNotPermitted
	}
	request, entities := question(action, run, resource, facts)
	answer, diagnostic := cedar.Authorize(r.set, entities, request)
	if len(diagnostic.Errors) > 0 {
		failed := make([]string, 0, len(diagnostic.Errors))
		for _, failure := range diagnostic.Errors {
			failed = append(failed, fmt.Sprintf("%s: %s", failure.PolicyID, failure.Message))
		}
		slices.Sort(failed)
		return nil, fmt.Errorf("%w: %s", ErrRuleFailed, strings.Join(failed, "; "))
	}
	if answer != cedar.Allow {
		return nil, ErrNotPermitted
	}
	permitted := make([]string, 0, len(diagnostic.Reasons))
	for _, reason := range diagnostic.Reasons {
		permitted = append(permitted, string(reason.PolicyID))
	}
	slices.Sort(permitted)
	return permitted, nil
}
