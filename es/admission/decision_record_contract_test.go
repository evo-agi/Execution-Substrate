package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"execution-substrate/es/controlstate"
)

// TestDecisionRecordContractNamesWhatTheCodeWrites holds the tables and the
// numbers of .docs/execution_lifecycle/contracts.md, section 5C, to the code:
// the fields of an entry and their order, the fields inside each, the stages,
// and the limits. decision_record_docs_contract_test.go pins the section's
// words. A change of a field or a stage is a new version of the entry's
// schema, as the section says.
func TestDecisionRecordContractNamesWhatTheCodeWrites(t *testing.T) {
	contents, err := os.ReadFile(filepath.Join(repositoryRootForAdmissionGuard(t), ".docs/execution_lifecycle/contracts.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, raw, starts := strings.Cut(string(contents), "\n## 5C. ")
	raw, _, ends := strings.Cut(raw, "\n## 6. ")
	if !starts || !ends {
		t.Fatal("contracts.md has no section 5C before section 6")
	}
	section := strings.Join(strings.Fields(raw), " ")

	entry := storedFullEntry(t)
	fields := contractTable(t, raw, "| Field | What it holds |")
	var written []string
	for _, field := range objectFields(t, entry) {
		written = append(written, field.name)
		row, ok := fields.rows[field.name]
		if !ok {
			t.Errorf("an entry has the field %q, which section 5C does not name", field.name)
			continue
		}
		value := field.value
		if bytes.HasPrefix(value, []byte("[")) {
			// A mount has the fields of `artifact` and one more, as its row says.
			var elements []json.RawMessage
			if err := json.Unmarshal(value, &elements); err != nil || len(elements) == 0 {
				t.Fatalf("read %s: %v", field.name, err)
			}
			artifact, _ := bytes.CutSuffix(fieldValue(t, entry, "artifact"), []byte("}"))
			if !strings.Contains(row, "Each has the fields of `artifact` and `target_path`") || string(elements[0]) != string(artifact)+`,"target_path":"x"}` {
				t.Errorf("section 5C does not say that an element of %q has these fields: %s", field.name, elements[0])
			}
			continue
		}
		if !bytes.HasPrefix(value, []byte("{")) {
			continue
		}
		for _, inner := range objectFields(t, value) {
			if !strings.Contains(row, "`"+inner.name+"`") {
				t.Errorf("section 5C does not name the field %q inside %q", inner.name, field.name)
			}
		}
	}
	if !slices.Equal(fields.names, written) {
		t.Errorf("section 5C names the fields\n%q\nand an entry has\n%q", fields.names, written)
	}

	if stages, table := decisionStagesInTheCode(t), contractTable(t, raw, "| Stage | What ES was doing |"); !slices.Equal(table.names, stages) {
		t.Errorf("section 5C names the stages\n%q\nand the code has\n%q", table.names, stages)
	}

	for _, want := range []string{
		"`name`, `" + controlstate.DecisionSchemaName + "`, and `version`, `" + controlstate.DecisionSchemaVersion + "`.",
		"| `operation` | `" + controlstate.DecisionPrepare + "` or `" + controlstate.DecisionSubmit + "`. |",
		"| `outcome` | `" + controlstate.DecisionAdmit + "`, `" + controlstate.DecisionRefuse + "` or `" + controlstate.DecisionUnknown + "`. |",
		"The record takes " + withThousands(controlstate.MaxDecisions) + " entries, of at most " + strconv.Itoa(controlstate.MaxDecisionBytes>>10) + " KiB each",
		"Once it has room for fewer than " + withThousands(decisionRoomWarning) + " more, ES says in its log, every " + withThousands(decisionRoomStep) + " entries, how much room is left.",
		"At most " + withThousands(controlstate.MaxDecisionsPerCaller) + " of them are of one caller,",
		"Once a caller has room for fewer than " + withThousands(callerRoomWarning) + " more, ES says in its log, every " + withThousands(decisionRoomStep) + " entries of that caller,",
		"it answers `" + strconv.Itoa(http.StatusServiceUnavailable) + "` `" + codeDecisionRecordUnavailable + "` in place of that decision",
		"The message is `" + decisionRecordUnavailableMessage + "`.",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("section 5C does not say %q, as the code does", want)
		}
	}
	if controlstate.MaxDecisions != 10*controlstate.MaxDecisionsPerCaller {
		t.Errorf("section 5C says that ten callers together can fill the record, and it takes %d entries of %d", controlstate.MaxDecisionsPerCaller, controlstate.MaxDecisions)
	}
}

// storedFullEntry stores a decision in which every field has a value and
// returns the entry's bytes.
func storedFullEntry(t *testing.T) []byte {
	t.Helper()
	var decision controlstate.Decision
	fillValue(t, reflect.ValueOf(&decision).Elem())
	decision.Operation, decision.Outcome = controlstate.DecisionSubmit, controlstate.DecisionUnknown
	database, err := controlstate.Open(context.Background(), newTestStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, _, err := database.AppendDecision(context.Background(), decision); err != nil {
		t.Fatal(err)
	}
	var entry []byte
	if err := database.Decisions(context.Background(), 0, func(stored controlstate.StoredDecision) error {
		entry = bytes.Clone(stored.Entry)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return entry
}

// fillValue gives value and everything in it a value that is not zero, so
// that no field is left out of the entry.
func fillValue(t *testing.T, value reflect.Value) {
	t.Helper()
	switch value.Kind() {
	case reflect.Pointer:
		value.Set(reflect.New(value.Type().Elem()))
		fillValue(t, value.Elem())
	case reflect.Slice:
		value.Set(reflect.MakeSlice(value.Type(), 1, 1))
		fillValue(t, value.Index(0))
	case reflect.Struct:
		for i := range value.NumField() {
			fillValue(t, value.Field(i))
		}
	case reflect.String:
		value.SetString("x")
	case reflect.Int, reflect.Int64:
		value.SetInt(1)
	case reflect.Bool:
		value.SetBool(true)
	default:
		t.Fatalf("a field of an entry is a %s: say here how to fill it", value.Kind())
	}
}

type objectField struct {
	name  string
	value json.RawMessage
}

// objectFields returns the fields of a JSON object in their order.
func objectFields(t *testing.T, object []byte) []objectField {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(object))
	if opening, err := decoder.Token(); err != nil || opening != json.Delim('{') {
		t.Fatalf("read an object: %v, %v", opening, err)
	}
	var fields []objectField
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			t.Fatal(err)
		}
		field := objectField{name: fmt.Sprint(name)}
		if err := decoder.Decode(&field.value); err != nil {
			t.Fatal(err)
		}
		fields = append(fields, field)
	}
	return fields
}

func fieldValue(t *testing.T, object []byte, name string) json.RawMessage {
	t.Helper()
	for _, field := range objectFields(t, object) {
		if field.name == name {
			return field.value
		}
	}
	t.Fatalf("no field %q", name)
	return nil
}

// contractRows are the rows of a table by the name in their first cell, and
// those names in order.
type contractRows struct {
	names []string
	rows  map[string]string
}

func contractTable(t *testing.T, section, header string) contractRows {
	t.Helper()
	_, table, found := strings.Cut(section, "\n"+header+"\n")
	if !found {
		t.Fatalf("section 5C has no table %q", header)
	}
	rows := contractRows{rows: map[string]string{}}
	for i, line := range strings.Split(table, "\n") {
		if i == 0 {
			continue // the line under the header
		}
		if !strings.HasPrefix(line, "|") {
			break
		}
		name, _, _ := strings.Cut(strings.TrimPrefix(line, "| `"), "`")
		rows.names = append(rows.names, name)
		rows.rows[name] = line
	}
	return rows
}

// decisionStagesInTheCode returns the values of the constants named stage...
// in decision_record.go, in their order.
func decisionStagesInTheCode(t *testing.T) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "decision_record.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var stages []string
	for _, declaration := range file.Decls {
		constants, ok := declaration.(*ast.GenDecl)
		if !ok || constants.Tok != token.CONST {
			continue
		}
		for _, spec := range constants.Specs {
			constant := spec.(*ast.ValueSpec)
			if !strings.HasPrefix(constant.Names[0].Name, "stage") {
				continue
			}
			value, err := strconv.Unquote(constant.Values[0].(*ast.BasicLit).Value)
			if err != nil {
				t.Fatal(err)
			}
			stages = append(stages, value)
		}
	}
	return stages
}

func withThousands(n int) string {
	digits := strconv.Itoa(n)
	for i := len(digits) - 3; i > 0; i -= 3 {
		digits = digits[:i] + "," + digits[i:]
	}
	return digits
}
