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
)

// Cedar answers a question about a name it does not know with a no. A rule
// that asks "context has timeout", where the fact is timeout_seconds, is
// correct Cedar: the answer is false for every run, Cedar's validation accepts
// it and does not look at what depends on it, and nothing fails when the rule
// is evaluated. After "unless" or "!", that no permits what the rule was
// written to refuse. So ES looks at every name in a rule itself, also in the
// parts that Cedar's validation skips, and takes only what is listed here: a
// form of Cedar that this file does not know is refused.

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
	for _, condition := range rule.Conditions {
		if err := names.values(condition.Body); err != nil {
			return err
		}
	}
	return nil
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
		return "", fmt.Errorf("it uses %s as a whole: name one fact of it, as in context.cpu", part.Name)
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
		return aValue, n.alike(part.Entity, kind(part.EntityType), setOf(kind(part.EntityType)))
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
		return aValue, n.alike(part.Right, left, setOf(left))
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
	case cedarast.NodeTypeExtensionCall:
		return aValue, n.values(part.Args...)
	case cedarast.NodeTypeHasTag, cedarast.NodeTypeGetTag:
		return "", errors.New("it asks for a tag, and ES gives none")
	}
	return "", notTaken(part)
}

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

// alike checks part, which has to be of one of the kinds.
func (n ruleNames) alike(part cedarast.IsNode, kinds ...kind) error {
	got, err := n.kindOf(part)
	if err != nil {
		return err
	}
	if !slices.Contains(kinds, got) {
		return fmt.Errorf("it uses %s where only %s can stand", got, kinds[0])
	}
	return nil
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
		if value.Type == actionType && !slices.Contains(n.actions, value) {
			return "", fmt.Errorf("it asks about %s, which is not one of its actions", value)
		}
		return kind(value.Type), nil
	}
	return "", notTaken(value)
}

// kindOfFact returns the kind of the fact called name that ES gives about a
// part of a rule: about the run in context, for one of the rule's actions at
// least, or about a package of the request.
func (n ruleNames) kindOfFact(about cedarast.IsNode, name types.String) (kind, error) {
	given := resolved.RecordType{}
	var whose string
	requested := true
	if variable, _ := about.(cedarast.NodeTypeVariable); variable.Name == "context" {
		var names []string
		for _, action := range n.actions {
			names = append(names, string(action.ID))
			maps.Copy(given, n.facts.Actions[action].AppliesTo.Context)
		}
		whose = "for " + strings.Join(names, " and ") + ", context"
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
