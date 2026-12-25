package ownerpolicy

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/cedar-policy/cedar-go/types"
	cedarast "github.com/cedar-policy/cedar-go/x/exp/ast"
	"github.com/cedar-policy/cedar-go/x/exp/schema/resolved"

	"execution-substrate/internal/callerallowlist"
	"execution-substrate/internal/callerauth"
)

// Cedar answers a question about a name it does not know with a no. A rule
// that asks "context has timeout", where the fact is timeout_seconds, is
// correct Cedar: the answer is false for every run, Cedar's validation accepts
// it and does not look at what depends on it, and nothing fails when the rule
// is evaluated. After "unless" or "!", that no permits what the rule was
// written to refuse. The same holds for a fact that only some of the rule's
// actions have, for the id of a caller or a package in a form that ES never
// gives, and for one caller after "in", where Cedar looks for a group and ES
// gives none. So ES looks at every name in a rule itself, also in the parts
// that Cedar's validation skips, and takes only what is listed here: a form of
// Cedar that this file does not know is refused.

// kind says what a part of a rule stands for: a value, one entity type, or a
// set of what another kind stands for.
type kind string

// aValue is a string, a number, true or false, or anything made of those.
const aValue = kind("a value")

func setOf(element kind) kind {
	if element == aValue {
		return aValue
	}
	return "a set of " + element
}

// ruleNames is what one rule may name: the actions it is for, and what
// FactsSchema gives those.
type ruleNames struct {
	facts   *resolved.Schema
	actions []types.EntityUID
}

// checkNames refuses a rule for actions that names anything ES never gives
// one of them, or that uses a caller, a package, an action or a value where
// another of these belongs.
func checkNames(rule *cedarast.Policy, actions []types.EntityUID) error {
	names := ruleNames{facts: factsSchema(), actions: actions}
	for _, scope := range []cedarast.IsScopeNode{rule.Principal, rule.Resource} {
		if err := names.scope(scope); err != nil {
			return err
		}
	}
	for _, condition := range rule.Conditions {
		if err := names.values(condition.Body); err != nil {
			return err
		}
	}
	return nil
}

// scope checks what a rule says about its caller or its package before the
// conditions.
func (n ruleNames) scope(scope cedarast.IsScopeNode) error {
	switch scope := scope.(type) {
	case cedarast.ScopeTypeAll, cedarast.ScopeTypeIs:
		return nil
	case cedarast.ScopeTypeEq:
		_, err := n.kindOfLiteral(scope.Entity)
		return err
	case cedarast.ScopeTypeIn, cedarast.ScopeTypeIsIn:
		return errNoGroups
	}
	return notTaken(scope)
}

func (n ruleNames) kindOf(part cedarast.IsNode) (kind, error) {
	switch part := part.(type) {
	case cedarast.NodeTypeVariable:
		switch part.Name {
		case "principal":
			return kind(callerType), nil
		case "action":
			return kind(actionType), nil
		case "resource":
			return kind(packageType), nil
		}
		return "", fmt.Errorf("it uses %s as a whole: name one fact of it, as in context.cpu_mhz", part.Name)
	case cedarast.NodeValue:
		return n.kindOfLiteral(part.Value)
	case cedarast.NodeTypeHas:
		if _, err := n.kindOfFact(part.Arg, part.Value); err != nil {
			return "", err
		}
		return aValue, nil
	case cedarast.NodeTypeAccess:
		return n.kindOfFact(part.Arg, part.Value)
	case cedarast.NodeTypeIs:
		return aValue, n.ofItsType(part)
	case cedarast.NodeTypeIsIn:
		if err := n.ofItsType(part.NodeTypeIs); err != nil {
			return "", err
		}
		return aValue, n.listOf(kind(part.EntityType), part.Entity)
	case cedarast.NodeTypeEquals:
		return aValue, n.sameKind(part.Left, part.Right)
	case cedarast.NodeTypeNotEquals:
		return aValue, n.sameKind(part.Left, part.Right)
	case cedarast.NodeTypeContainsAll:
		return aValue, n.sameKind(part.Left, part.Right)
	case cedarast.NodeTypeContainsAny:
		return aValue, n.sameKind(part.Left, part.Right)
	case cedarast.NodeTypeIn:
		left, err := n.kindOf(part.Left)
		if err != nil {
			return "", err
		}
		return aValue, n.listOf(left, part.Right)
	case cedarast.NodeTypeContains:
		element, err := n.kindOf(part.Right)
		if err != nil {
			return "", err
		}
		return aValue, n.alike(part.Left, setOf(element))
	case cedarast.NodeTypeSet:
		if len(part.Elements) == 0 {
			return "", errors.New("it has an empty set, which Cedar does not take in a rule")
		}
		element, err := n.kindOf(part.Elements[0])
		if err != nil {
			return "", err
		}
		for _, other := range part.Elements[1:] {
			if err := n.alike(other, element); err != nil {
				return "", err
			}
		}
		return setOf(element), nil
	case cedarast.NodeTypeIfThenElse:
		if err := n.values(part.If); err != nil {
			return "", err
		}
		then, err := n.kindOf(part.Then)
		if err != nil {
			return "", err
		}
		return then, n.alike(part.Else, then)
	case cedarast.NodeTypeAnd:
		return aValue, n.values(part.Left, part.Right)
	case cedarast.NodeTypeOr:
		return aValue, n.values(part.Left, part.Right)
	case cedarast.NodeTypeNot:
		return aValue, n.values(part.Arg)
	case cedarast.NodeTypeLessThan:
		return aValue, n.values(part.Left, part.Right)
	case cedarast.NodeTypeLessThanOrEqual:
		return aValue, n.values(part.Left, part.Right)
	case cedarast.NodeTypeGreaterThan:
		return aValue, n.values(part.Left, part.Right)
	case cedarast.NodeTypeGreaterThanOrEqual:
		return aValue, n.values(part.Left, part.Right)
	case cedarast.NodeTypeAdd:
		return aValue, n.values(part.Left, part.Right)
	case cedarast.NodeTypeSub:
		return aValue, n.values(part.Left, part.Right)
	case cedarast.NodeTypeMult:
		return aValue, n.values(part.Left, part.Right)
	case cedarast.NodeTypeNegate:
		return aValue, n.values(part.Arg)
	case cedarast.NodeTypeLike:
		return aValue, n.values(part.Arg)
	case cedarast.NodeTypeHasTag, cedarast.NodeTypeGetTag:
		return "", errors.New("it asks for a tag, and ES gives none")
	}
	return "", notTaken(part)
}

var errNoGroups = errors.New("it has one caller, package or action after in, and ES gives no groups: write == for that one, or, in a condition, in [...] with each one")

func notTaken(part any) error {
	return fmt.Errorf("it uses a form of Cedar that ES does not take (%s)", strings.TrimPrefix(fmt.Sprintf("%T", part), "ast.NodeType"))
}

// values checks parts that each have to be a value.
func (n ruleNames) values(parts ...cedarast.IsNode) error {
	for _, part := range parts {
		if err := n.alike(part, aValue); err != nil {
			return err
		}
	}
	return nil
}

func (n ruleNames) sameKind(left, right cedarast.IsNode) error {
	want, err := n.kindOf(left)
	if err != nil {
		return err
	}
	return n.alike(right, want)
}

// alike checks part, which has to be of the kind want.
func (n ruleNames) alike(part cedarast.IsNode, want kind) error {
	got, err := n.kindOf(part)
	if err != nil {
		return err
	}
	return mustBe(got, want)
}

func mustBe(got, want kind) error {
	if got != want {
		return fmt.Errorf("it uses %s where only %s can stand", got, want)
	}
	return nil
}

// listOf checks what stands after in, which has to be a list of element.
func (n ruleNames) listOf(element kind, part cedarast.IsNode) error {
	if element == aValue {
		return mustBe(element, "a caller, a package or an action")
	}
	got, err := n.kindOf(part)
	if err != nil {
		return err
	}
	if got == element {
		return errNoGroups
	}
	return mustBe(got, setOf(element))
}

// ofItsType checks a question about the type of an entity. Each entity in a
// rule has one type, so another one is never the answer.
func (n ruleNames) ofItsType(part cedarast.NodeTypeIs) error {
	got, err := n.kindOf(part.Left)
	if err != nil {
		return err
	}
	if got != kind(part.EntityType) {
		return fmt.Errorf("it asks for the type %s where %s stands, and the answer is always no", part.EntityType, got)
	}
	return nil
}

func (n ruleNames) kindOfLiteral(value types.Value) (kind, error) {
	switch value := value.(type) {
	case types.String, types.Long, types.Boolean:
		return aValue, nil
	case types.EntityUID:
		return kind(value.Type), n.canBe(value)
	}
	return "", notTaken(value)
}

// canBe refuses a caller, a package or an action that ES never asks a rule
// about. Cedar compares ids byte for byte, so one in another form than ES's
// own equals nothing.
func (n ruleNames) canBe(entity types.EntityUID) error {
	switch entity.Type {
	case actionType:
		if !slices.Contains(n.actions, entity) {
			return fmt.Errorf("it asks about %s, which is not one of its actions", entity)
		}
	case packageType:
		if !isDigest(string(entity.ID)) {
			return fmt.Errorf("it names %s, and no package has that id: write sha256: and 64 lowercase hexadecimal digits", entity)
		}
	case callerType:
		id, err := callerauth.ParseSPIFFEID(string(entity.ID))
		if err != nil || callerallowlist.ValidatePrefix(id.Path()) != nil {
			return fmt.Errorf("it names %s, and no caller has that id: write the whole SPIFFE ID of a caller or a publisher, as in spiffe://%s/user/alice", entity, callerauth.TrustDomain)
		}
	default:
		return fmt.Errorf("it names %s, and ES has nothing of that type", entity)
	}
	return nil
}

// kindOfFact returns the kind of the fact called name that ES gives about a
// part of a rule: about the run in context, for each of the rule's actions, or
// about a package of the request.
func (n ruleNames) kindOfFact(about cedarast.IsNode, name types.String) (kind, error) {
	given := resolved.RecordType{}
	var whose string
	requested := true
	if variable, _ := about.(cedarast.NodeTypeVariable); variable.Name == "context" {
		var all, some []string
		for i, action := range n.actions {
			context := n.facts.Actions[action].AppliesTo.Context
			if i == 0 {
				given = maps.Clone(context)
			}
			maps.DeleteFunc(given, func(fact types.String, _ resolved.Attribute) bool {
				_, ok := context[fact]
				return !ok
			})
			all = append(all, string(action.ID))
			if _, ok := context[name]; ok {
				some = append(some, string(action.ID))
			}
		}
		if len(some) > 0 && len(some) < len(all) {
			return "", fmt.Errorf("context.%[1]s is there only for %[2]s: write a rule of its own for %[2]s", name, joined(some))
		}
		whose = "for " + joined(all) + ", context"
	} else {
		entity, err := n.kindOf(about)
		if err != nil {
			return "", err
		}
		whose = string(entity)
		given = n.facts.Entities[types.EntityType(entity)].Shape
		requested = isPackageOfTheRequest(about)
	}
	fact, ok := given[name]
	if !ok {
		return "", fmt.Errorf("%s has no %q: it has %s", whose, name, listed(given))
	}
	if !requested {
		return "", fmt.Errorf("it asks for the %q of a package that is neither resource nor context.package, and ES gives facts about those two only", name)
	}
	if entity, ok := fact.Type.(resolved.EntityType); ok {
		return kind(entity), nil
	}
	return aValue, nil
}

func joined(actions []string) string { return strings.Join(actions, " and ") }

// isPackageOfTheRequest says whether part is a package that ES gives Cedar the
// facts of. Of any other, such as one that the rule writes out by its digest,
// Cedar knows nothing: it answers "has" with a no there too.
func isPackageOfTheRequest(part cedarast.IsNode) bool {
	switch part := part.(type) {
	case cedarast.NodeTypeVariable:
		return part.Name == "resource"
	case cedarast.NodeTypeAccess:
		about, _ := part.Arg.(cedarast.NodeTypeVariable)
		return about.Name == "context" && part.Value == "package"
	}
	return false
}

func listed(facts resolved.RecordType) string {
	if len(facts) == 0 {
		return "no facts"
	}
	var names []string
	for name := range facts {
		names = append(names, string(name))
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}
