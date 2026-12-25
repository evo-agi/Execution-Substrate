package admission

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"execution-substrate/es/admission/internal/reliablesubmit"
)

func privateReplayRuleKey() string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x31}, 32))
}

func privateReplayRuleDocument(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	document := map[string]any{
		"schema_version": reliableSubmitRequestSchema,
		"reliable_submit": map[string]any{
			"contract":   reliableSubmitContract,
			"submit_key": privateReplayRuleKey(),
		},
		"invocation": map[string]any{
			"artifact_digest":        "sha256:a",
			"derivation_spec_digest": "sha256:b",
			"output_id":              "o",
		},
	}
	if mutate != nil {
		mutate(document)
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func privateReplayRuleInvocation(d map[string]any) map[string]any {
	return d["invocation"].(map[string]any)
}

func privateReplayRuleMount(extra map[string]any) map[string]any {
	mount := map[string]any{
		"source":      map[string]any{"artifact_digest": "a"},
		"target_path": "/execution/mounts/m",
	}
	for key, value := range extra {
		mount[key] = value
	}
	return mount
}

func privateReplayRuleInvField(key string, value any) func(map[string]any) {
	return func(d map[string]any) { privateReplayRuleInvocation(d)[key] = value }
}

func privateReplayRuleRelField(key string, value any) func(map[string]any) {
	return func(d map[string]any) { d["reliable_submit"].(map[string]any)[key] = value }
}

func privateReplayRuleResources(value any) func(map[string]any) {
	return func(d map[string]any) { d["resources"] = value }
}

func privateReplayRuleSingleMount(extra map[string]any) func(map[string]any) {
	return func(d map[string]any) {
		privateReplayRuleInvocation(d)["mounts"] = []any{privateReplayRuleMount(extra)}
	}
}

func privateReplayRuleManyMap(prefix string, count int) map[string]any {
	result := map[string]any{}
	for i := 0; i < count; i++ {
		result[fmt.Sprintf("%s%03d", prefix, i)] = "v"
	}
	return result
}

func privateReplayRuleTargetPath(length int) string {
	const prefix = "/execution/mounts"
	result := prefix
	for len(result) < length {
		remaining := length - len(result)
		if remaining == 1 {
			result += "/"
			break
		}
		result += "/" + strings.Repeat("t", min(255, remaining-1))
	}
	return result
}

func privateReplayRuleParse(t *testing.T, raw []byte) (privateReplayDelivery, error) {
	t.Helper()
	return parsePrivateReplayDelivery(raw, privateReplayCaller(t))
}

func TestPrivateReplayIntentRefusesInvalidGrammarAndFields(t *testing.T) {
	key := privateReplayRuleKey()
	for name, mutate := range map[string]func(map[string]any){
		"wrong schema version":                   func(d map[string]any) { d["schema_version"] = "other" },
		"wrong contract":                         privateReplayRuleRelField("contract", "other"),
		"empty artifact digest":                  privateReplayRuleInvField("artifact_digest", ""),
		"artifact digest too long":               privateReplayRuleInvField("artifact_digest", strings.Repeat("a", 257)),
		"empty derivation digest":                privateReplayRuleInvField("derivation_spec_digest", ""),
		"derivation digest too long":             privateReplayRuleInvField("derivation_spec_digest", strings.Repeat("a", 257)),
		"empty output id":                        privateReplayRuleInvField("output_id", ""),
		"output id too long":                     privateReplayRuleInvField("output_id", strings.Repeat("a", 257)),
		"unknown invocation schema version":      privateReplayRuleInvField("schema_version", "v2"),
		"invocation schema version not a string": privateReplayRuleInvField("schema_version", 1),
		"noncanonical submit key":                privateReplayRuleRelField("submit_key", key[:42]+"B"),
		"unknown outer field":                    func(d map[string]any) { d["extra"] = true },
		"unknown reliable field":                 privateReplayRuleRelField("extra", true),
		"unknown invocation field":               privateReplayRuleInvField("extra", true),
		"resources object has an extra field":    privateReplayRuleResources(map[string]any{"cpu": 1, "memory_mb": 2, "extra": 3}),
		"resources memory is not a number":       privateReplayRuleResources(map[string]any{"cpu": 1, "memory_mb": "1"}),
		"resources cpu zero":                     privateReplayRuleResources(map[string]any{"cpu": 0, "memory_mb": 2}),
		"resources cpu too large":                privateReplayRuleResources(map[string]any{"cpu": 2147483648, "memory_mb": 2}),
		"resources memory zero":                  privateReplayRuleResources(map[string]any{"cpu": 1, "memory_mb": 0}),
		"resources memory too large":             privateReplayRuleResources(map[string]any{"cpu": 1, "memory_mb": 2147483648}),
		"timeout not a number":                   func(d map[string]any) { d["timeout_seconds"] = "1" },
		"timeout too large":                      func(d map[string]any) { d["timeout_seconds"] = 2147483648 },
		"sync mode":                              func(d map[string]any) { d["mode"] = "sync" },
		"mode not a string":                      func(d map[string]any) { d["mode"] = 1 },
		"argv not an array":                      privateReplayRuleInvField("argv", "x"),
		"argv item not string":                   privateReplayRuleInvField("argv", []any{1}),
		"argv too many":                          privateReplayRuleInvField("argv", make([]string, 101)),
		"argv item too long":                     privateReplayRuleInvField("argv", []string{strings.Repeat("a", 65537)}),
		"env not an object":                      privateReplayRuleInvField("env", []any{}),
		"env value not string":                   privateReplayRuleInvField("env", map[string]any{"a": 1}),
		"env too many entries":                   privateReplayRuleInvField("env", privateReplayRuleManyMap("k", 129)),
		"env key too long":                       privateReplayRuleInvField("env", map[string]any{strings.Repeat("k", 1025): "v"}),
		"env value too long":                     privateReplayRuleInvField("env", map[string]any{"k": strings.Repeat("v", 65537)}),
		"annotations too many entries":           privateReplayRuleInvField("annotations", privateReplayRuleManyMap("k", 129)),
		"annotations key too long":               privateReplayRuleInvField("annotations", map[string]any{strings.Repeat("k", 1025): "v"}),
		"annotations value too long":             privateReplayRuleInvField("annotations", map[string]any{"k": strings.Repeat("v", 65537)}),
		"mounts not an array":                    privateReplayRuleInvField("mounts", 1),
		"mounts too many": func(d map[string]any) {
			mounts := make([]any, 9)
			for i := range mounts {
				mounts[i] = privateReplayRuleMount(nil)
			}
			privateReplayRuleInvocation(d)["mounts"] = mounts
		},
		"mount unknown field":          privateReplayRuleSingleMount(map[string]any{"extra": true}),
		"mount source unknown field":   privateReplayRuleSingleMount(map[string]any{"source": map[string]any{"artifact_digest": "a", "extra": true}}),
		"mount source digest empty":    privateReplayRuleSingleMount(map[string]any{"source": map[string]any{"artifact_digest": ""}}),
		"mount source digest too long": privateReplayRuleSingleMount(map[string]any{"source": map[string]any{"artifact_digest": strings.Repeat("a", 257)}}),
		"mount target missing":         privateReplayRuleSingleMount(map[string]any{"target_path": ""}),
		"mount target relative":        privateReplayRuleSingleMount(map[string]any{"target_path": "relative/path"}),
		"mount target outside root":    privateReplayRuleSingleMount(map[string]any{"target_path": "/etc/passwd"}),
		"mount target too long":        privateReplayRuleSingleMount(map[string]any{"target_path": privateReplayRuleTargetPath(1025)}),
		"mount target name too long":   privateReplayRuleSingleMount(map[string]any{"target_path": "/execution/mounts/" + strings.Repeat("n", 256)}),
		"mount read_only not boolean":  privateReplayRuleSingleMount(map[string]any{"read_only": "true"}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := privateReplayRuleParse(t, privateReplayRuleDocument(t, mutate))
			if err == nil {
				t.Fatal("invalid private replay delivery was accepted")
			}
			t.Logf("refusal: %v", err)
			if !errors.Is(err, errPrivateReplayInvalidDelivery) {
				t.Fatalf("wrong refusal kind: %v", err)
			}
		})
	}
}

func TestPrivateReplayIntentParserRefusesMalformedJSON(t *testing.T) {
	base := privateReplayRuleDocument(t, func(d map[string]any) {
		invocation := privateReplayRuleInvocation(d)
		invocation["env"] = map[string]any{"k": "VALUE"}
		invocation["argv"] = []string{"a", "b"}
		invocation["mounts"] = []any{privateReplayRuleMount(map[string]any{"read_only": false})}
		d["mode"], d["timeout_seconds"] = "async", 1
	})
	replace := func(old, new []byte) []byte {
		t.Helper()
		if bytes.Count(base, old) != 1 {
			t.Fatalf("malformed JSON fixture lost anchor %q", old)
		}
		return bytes.Replace(base, old, new, 1)
	}
	ending := func() []byte {
		t.Helper()
		index := bytes.Index(base, []byte(`"VALUE"`))
		if index < 0 {
			t.Fatal("malformed JSON fixture lost its string anchor")
		}
		return append([]byte(nil), base[:index+1]...)
	}
	for name, raw := range map[string][]byte{
		"invalid UTF-8 in string":             replace([]byte(`"VALUE"`), []byte{'"', 0xff, '"'}),
		"malformed boolean literal":           replace([]byte("false"), []byte("falsx")),
		"missing object colon":                replace([]byte(`"mode":"async"`), []byte(`"mode"x"async"`)),
		"missing object comma":                replace([]byte(`"mode":"async",`), []byte(`"mode":"async"x`)),
		"missing array comma":                 replace([]byte(`["a","b"]`), []byte(`["a"x"b"]`)),
		"raw control character in string":     replace([]byte(`"VALUE"`), []byte{'"', 'V', 0x1f, 'A', '"'}),
		"low surrogate without escape prefix": replace([]byte(`"VALUE"`), []byte(`"\uD800xxDC00"`)),
		"low surrogate below range":           replace([]byte(`"VALUE"`), []byte(`"\uD800\u0041"`)),
		"low surrogate above range":           replace([]byte(`"VALUE"`), []byte(`"\uD800\uE000"`)),
		"trailing backslash at end":           append(ending(), '\\'),
		"truncated unicode escape at end":     append(ending(), []byte(`\u12`)...),
		"over the raw byte limit":             append(bytes.Clone(base), bytes.Repeat([]byte{' '}, 262145-len(base))...),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := privateReplayRuleParse(t, raw)
			if err == nil {
				t.Fatal("malformed private replay JSON was accepted")
			}
			t.Logf("refusal: %v", err)
			if !errors.Is(err, errPrivateReplayInvalidDelivery) {
				t.Fatalf("wrong refusal kind: %v", err)
			}
		})
	}
}

func TestPrivateReplayIntentAcceptsBoundaryValuesAndPreservesPresence(t *testing.T) {
	caller := privateReplayCaller(t)
	parse := func(t *testing.T, raw []byte) privateReplayDelivery {
		t.Helper()
		delivery, err := parsePrivateReplayDelivery(raw, caller)
		if err != nil {
			t.Fatalf("valid delivery refused: %v", err)
		}
		return delivery
	}
	t.Run("raw length and JSON whitespace", func(t *testing.T) {
		base := privateReplayRuleDocument(t, func(d map[string]any) {
			privateReplayRuleInvocation(d)["artifact_digest"] = "a"
			privateReplayRuleInvocation(d)["derivation_spec_digest"] = "b"
		})
		parse(t, append(bytes.Clone(base), bytes.Repeat([]byte{' '}, 262144-len(base))...))
		spaced := bytes.ReplaceAll(base, []byte(":"), []byte(":\n\t\r "))
		parse(t, bytes.ReplaceAll(spaced, []byte(","), []byte(",\n\t\r ")))
	})
	t.Run("field, count and byte boundaries", func(t *testing.T) {
		longKey := strings.Repeat("k", 1024)
		env := privateReplayRuleManyMap("e", 127)
		env[longKey] = strings.Repeat("v", 65536)
		longAnnotationKey := strings.Repeat("j", 1024)
		annotations := privateReplayRuleManyMap("a", 127)
		annotations[longAnnotationKey] = strings.Repeat("w", 65536)
		argv := make([]string, 100)
		argv[0] = strings.Repeat("a", 65536)
		target := privateReplayRuleTargetPath(1024)
		mount := privateReplayRuleMount(map[string]any{
			"source":      map[string]any{"artifact_digest": strings.Repeat("m", 256)},
			"target_path": target,
		})
		mounts := make([]any, 8)
		for i := range mounts {
			mounts[i] = mount
		}
		raw := privateReplayRuleDocument(t, func(d map[string]any) {
			invocation := privateReplayRuleInvocation(d)
			invocation["artifact_digest"] = strings.Repeat("a", 256)
			invocation["derivation_spec_digest"] = strings.Repeat("b", 256)
			invocation["output_id"] = strings.Repeat("c", 256)
			invocation["schema_version"] = ""
			invocation["argv"] = argv
			invocation["env"] = env
			invocation["annotations"] = annotations
			invocation["mounts"] = mounts
			d["resources"] = map[string]any{"cpu": 2147483647, "memory_mb": 2147483647}
			d["mode"] = "async"
			d["timeout_seconds"] = 2147483647
		})
		delivery := parse(t, raw)
		request := delivery.request
		if !delivery.originalIntent.invocationSchema.present || delivery.originalIntent.invocationSchema.value != "" ||
			request.SchemaVersion != "v1" || request.Invocation.SchemaVersion != "" ||
			request.Mode != ExecutionModeAsync || request.TimeoutSeconds != 2147483647 ||
			request.Resources == nil || request.Resources.CPU != 2147483647 || request.Resources.MemoryMB != 2147483647 {
			t.Fatal("parsed request fields do not match the delivery")
		}
		if len(request.Invocation.Argv) != 100 || len(request.Invocation.Argv[0]) != 65536 ||
			len(request.Invocation.Env) != 128 || len(request.Invocation.Env[longKey]) != 65536 ||
			len(request.Invocation.Annotations) != 128 || len(request.Invocation.Annotations[longAnnotationKey]) != 65536 ||
			len(request.Invocation.Mounts) != 8 || len(target) != 1024 ||
			len(request.Invocation.Mounts[0].Source.ArtifactDigest) != 256 ||
			request.Invocation.Mounts[0].TargetPath != target {
			t.Fatal("parsed count or byte boundaries were lost")
		}
	})
	t.Run("largest value accepted and one more refused", func(t *testing.T) {
		build := func(mutate func(map[string]any)) []byte {
			return privateReplayRuleDocument(t, mutate)
		}
		base := build(nil)
		mountList := func(count int) []any {
			mounts := make([]any, count)
			for i := range mounts {
				mounts[i] = privateReplayRuleMount(nil)
			}
			return mounts
		}
		invocationField := func(key string, value any) []byte {
			return build(privateReplayRuleInvField(key, value))
		}
		mountSource := func(length int) []byte {
			return build(privateReplayRuleSingleMount(map[string]any{
				"source": map[string]any{"artifact_digest": strings.Repeat("m", length)},
			}))
		}
		mountTarget := func(target string) []byte {
			return build(privateReplayRuleSingleMount(map[string]any{"target_path": target}))
		}
		for _, tc := range []struct {
			name, limit string
			accepted    []byte
			refused     []byte
		}{
			{"raw JSON body 262144 bytes", "262144",
				append(bytes.Clone(base), bytes.Repeat([]byte{' '}, 262144-len(base))...),
				append(bytes.Clone(base), bytes.Repeat([]byte{' '}, 262145-len(base))...)},
			{"artifact_digest 256 bytes", "256",
				invocationField("artifact_digest", strings.Repeat("a", 256)),
				invocationField("artifact_digest", strings.Repeat("a", 257))},
			{"derivation_spec_digest 256 bytes", "256",
				invocationField("derivation_spec_digest", strings.Repeat("b", 256)),
				invocationField("derivation_spec_digest", strings.Repeat("b", 257))},
			{"output_id 256 bytes", "256",
				invocationField("output_id", strings.Repeat("c", 256)),
				invocationField("output_id", strings.Repeat("c", 257))},
			{"timeout_seconds 2147483647", "2147483647",
				build(func(d map[string]any) { d["timeout_seconds"] = 2147483647 }),
				build(func(d map[string]any) { d["timeout_seconds"] = 2147483648 })},
			{"resources cpu 2147483647", "2147483647",
				build(privateReplayRuleResources(map[string]any{"cpu": 2147483647, "memory_mb": 1})),
				build(privateReplayRuleResources(map[string]any{"cpu": 2147483648, "memory_mb": 1}))},
			{"resources memory_mb 2147483647", "2147483647",
				build(privateReplayRuleResources(map[string]any{"cpu": 1, "memory_mb": 2147483647})),
				build(privateReplayRuleResources(map[string]any{"cpu": 1, "memory_mb": 2147483648}))},
			{"argv count 100", "100",
				invocationField("argv", make([]string, 100)),
				invocationField("argv", make([]string, 101))},
			{"argv argument 65536 bytes", "65536",
				invocationField("argv", []string{strings.Repeat("a", 65536)}),
				invocationField("argv", []string{strings.Repeat("a", 65537)})},
			{"env count 128", "128",
				invocationField("env", privateReplayRuleManyMap("e", 128)),
				invocationField("env", privateReplayRuleManyMap("e", 129))},
			{"env key 1024 bytes", "1024",
				invocationField("env", map[string]any{strings.Repeat("k", 1024): "v"}),
				invocationField("env", map[string]any{strings.Repeat("k", 1025): "v"})},
			{"env value 65536 bytes", "65536",
				invocationField("env", map[string]any{"k": strings.Repeat("v", 65536)}),
				invocationField("env", map[string]any{"k": strings.Repeat("v", 65537)})},
			{"annotations count 128", "128",
				invocationField("annotations", privateReplayRuleManyMap("a", 128)),
				invocationField("annotations", privateReplayRuleManyMap("a", 129))},
			{"annotations key 1024 bytes", "1024",
				invocationField("annotations", map[string]any{strings.Repeat("k", 1024): "v"}),
				invocationField("annotations", map[string]any{strings.Repeat("k", 1025): "v"})},
			{"annotations value 65536 bytes", "65536",
				invocationField("annotations", map[string]any{"k": strings.Repeat("v", 65536)}),
				invocationField("annotations", map[string]any{"k": strings.Repeat("v", 65537)})},
			{"mounts count 8", "8",
				invocationField("mounts", mountList(8)),
				invocationField("mounts", mountList(9))},
			{"mount artifact_digest 256 bytes", "256",
				mountSource(256),
				mountSource(257)},
			{"mount target_path length 1024 bytes", "1024",
				mountTarget(privateReplayRuleTargetPath(1024)),
				mountTarget(privateReplayRuleTargetPath(1025))},
			{"mount target_path name 255 bytes", "255",
				mountTarget("/execution/mounts/" + strings.Repeat("n", 255)),
				mountTarget("/execution/mounts/" + strings.Repeat("n", 256))},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := parsePrivateReplayDelivery(tc.accepted, caller); err != nil {
					t.Fatalf("the limit of %s bytes was refused: %v", tc.limit, err)
				}
				_, err := parsePrivateReplayDelivery(tc.refused, caller)
				if err == nil {
					t.Fatalf("one more than %s bytes was accepted", tc.limit)
				}
				t.Logf("refusal: %v", err)
				if !errors.Is(err, errPrivateReplayInvalidDelivery) {
					t.Fatalf("wrong refusal kind one more than %s bytes: %v", tc.limit, err)
				}
			})
		}
	})
	t.Run("optional presence is not collapsed", func(t *testing.T) {
		sparse, err := privateReplayRuleParse(t, privateReplayRuleDocument(t, nil))
		if err != nil {
			t.Fatal(err)
		}
		sparseEncoder := privateReplayEncoder{}
		sparseCanonical := sparseEncoder.original(sparse.originalIntent)
		for name, mutate := range map[string]func(map[string]any){
			"mode":        func(d map[string]any) { d["mode"] = "" },
			"timeout":     func(d map[string]any) { d["timeout_seconds"] = 0 },
			"argv":        privateReplayRuleInvField("argv", []string{}),
			"env":         privateReplayRuleInvField("env", map[string]string{}),
			"annotations": privateReplayRuleInvField("annotations", map[string]string{}),
			"mounts":      privateReplayRuleInvField("mounts", []any{}),
		} {
			t.Run(name, func(t *testing.T) {
				delivery, err := privateReplayRuleParse(t, privateReplayRuleDocument(t, mutate))
				if err != nil {
					t.Fatal(err)
				}
				encoder := privateReplayEncoder{}
				if bytes.Equal(sparseCanonical, encoder.original(delivery.originalIntent)) || encoder.err != nil {
					t.Fatalf("presence of %s collapsed into an absent field", name)
				}
			})
		}
	})
	t.Run("all request fields are mapped", func(t *testing.T) {
		raw := privateReplayRuleDocument(t, func(d map[string]any) {
			invocation := privateReplayRuleInvocation(d)
			invocation["schema_version"] = "v1"
			invocation["argv"] = []string{"x", "y"}
			invocation["env"] = map[string]string{"B": "2", "A": "1"}
			invocation["annotations"] = map[string]string{runtimeProfileAnnotationKey: "  profile  "}
			invocation["mounts"] = []any{
				privateReplayRuleMount(map[string]any{"source": map[string]any{"artifact_digest": "sha256:m"}, "read_only": false}),
				privateReplayRuleMount(map[string]any{"source": map[string]any{"artifact_digest": "sha256:n"}, "target_path": "/execution/mounts/n", "read_only": true}),
			}
			d["mode"], d["timeout_seconds"], d["resources"] = "async", 10, map[string]any{"cpu": 12, "memory_mb": 34}
		})
		request := parse(t, raw).request
		if request.SchemaVersion != "v1" || request.Invocation.SchemaVersion != "v1" ||
			request.Invocation.ArtifactDigest != "sha256:a" || request.Invocation.DerivationSpecDigest != "sha256:b" ||
			request.Invocation.OutputID != "o" || request.Mode != ExecutionModeAsync || request.TimeoutSeconds != 10 ||
			request.Resources == nil || request.Resources.CPU != 12 || request.Resources.MemoryMB != 34 ||
			strings.Join(request.Invocation.Argv, "\x00") != "x\x00y" ||
			request.Invocation.Env["A"] != "1" || request.Invocation.Env["B"] != "2" ||
			request.Invocation.Annotations[runtimeProfileAnnotationKey] != "profile" {
			t.Fatal("top-level request or invocation fields were not mapped")
		}
		if len(request.Invocation.Mounts) != 2 {
			t.Fatal("mount source, target or read_only was not preserved")
		}
		first := request.Invocation.Mounts[0]
		second := request.Invocation.Mounts[1]
		if first.Source.ArtifactDigest != "sha256:m" || first.TargetPath != "/execution/mounts/m" || first.ReadOnly ||
			second.Source.ArtifactDigest != "sha256:n" || second.TargetPath != "/execution/mounts/n" || !second.ReadOnly {
			t.Fatal("mount source, target or read_only was not preserved")
		}
		delivery := parse(t, raw)
		if !delivery.originalIntent.profile.present || delivery.originalIntent.profile.value != "profile" ||
			!delivery.family.validated || !delivery.refs.claimID.Valid() {
			t.Fatal("profile, family or claim refs were not preserved")
		}
	})
	t.Run("JSON string escapes decode", func(t *testing.T) {
		raw := []byte(`{"schema_version":` + string(privateReplayRuleMustJSON(t, reliableSubmitRequestSchema)) +
			`,"reliable_submit":{"contract":` + string(privateReplayRuleMustJSON(t, reliableSubmitContract)) +
			`,"submit_key":` + string(privateReplayRuleMustJSON(t, privateReplayRuleKey())) +
			`},"invocation":{"artifact_digest":"sha256:a","derivation_spec_digest":"sha256:b","output_id":"o",` +
			`"env":{"esc":"\"\\\/\b\f\n\r\t","hex":"\u00e9\u00C9","pair":"\uD83D\uDE00"}}}`)
		env := parse(t, raw).request.Invocation.Env
		if env["esc"] != "\"\\/\b\f\n\r\t" || env["hex"] != "éÉ" || env["pair"] != "😀" {
			t.Fatalf("JSON escape sequences were decoded incorrectly: %q %q %q", env["esc"], env["hex"], env["pair"])
		}
	})
}

func privateReplayRuleMustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPrivateReplaySyntheticCallerFactRefusesInvalidURI(t *testing.T) {
	const validURI = "spiffe://execution.internal/operator/local"
	for _, uri := range []string{"", "spiffe://", " " + validURI, validURI + " ", validURI + "\x00"} {
		fact, err := newSyntheticCallerFact(uri)
		if err == nil {
			t.Fatalf("invalid caller URI %q was accepted", uri)
		}
		t.Logf("refusal: %v", err)
		if !errors.Is(err, errPrivateReplayInvalidDelivery) || fact.valid || fact.canonicalURI != "" {
			t.Fatalf("invalid caller URI %q gave fact=%+v err=%v", uri, fact, err)
		}
	}
	fact, err := newSyntheticCallerFact(validURI)
	if err != nil || !fact.valid || fact.canonicalURI != validURI || fact.grant.Principal() != validURI {
		t.Fatalf("valid caller URI %q gave fact=%+v err=%v", validURI, fact, err)
	}
}

func TestPrivateReplayKeyBundleAndCatalogRules(t *testing.T) {
	bundle := func(t *testing.T, bindingID string, bindingByte byte, envelopeID string, envelopeByte byte) privateSyntheticKeyBundle {
		t.Helper()
		result, err := newPrivateSyntheticKeyBundle(bindingID, bytes.Repeat([]byte{bindingByte}, 32), envelopeID, bytes.Repeat([]byte{envelopeByte}, 32))
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	for _, test := range []struct {
		name                  string
		bindingID, envelopeID string
		bindingByte           byte
		envelopeByte          byte
	}{
		{"empty binding ID", "", "Envelope-A", 0x41, 0x42},
		{"empty envelope ID", "Binding-A", "", 0x41, 0x42},
		{"same key IDs", "Same-ID", "Same-ID", 0x41, 0x42},
		{"equal key material", "Binding-A", "Envelope-A", 0x41, 0x41},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := newPrivateSyntheticKeyBundle(test.bindingID, bytes.Repeat([]byte{test.bindingByte}, 32),
				test.envelopeID, bytes.Repeat([]byte{test.envelopeByte}, 32))
			if err == nil {
				t.Fatal("invalid key bundle was accepted")
			}
			t.Logf("refusal: %v", err)
			if !errors.Is(err, errPrivateReplayUnavailable) {
				t.Fatalf("wrong refusal kind: %v", err)
			}
		})
	}
	active := bundle(t, "Binding-A", 0x41, "Envelope-A", 0x42)
	if active.bindingID != "Binding-A" || active.envelopeID != "Envelope-A" || !active.binding.validated {
		t.Fatal("valid key bundle did not preserve its IDs and binding")
	}
	other := bundle(t, "Binding-B", 0x43, "Envelope-B", 0x44)
	catalog, err := newPrivateSyntheticKeyCatalog(active, other)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := catalog.original("Binding-A", "Envelope-A"); err != nil || got.bindingID != "Binding-A" || got.envelopeID != "Envelope-A" {
		t.Fatalf("active pair lookup: %+v %v", got, err)
	}
	if _, err := catalog.original("Binding-Missing", "Envelope-Missing"); !errors.Is(err, errPrivateReplayUnavailable) {
		t.Fatalf("unknown key pair refusal: %v", err)
	}
	unvalidated := bundle(t, "Binding-C", 0x45, "Envelope-C", 0x46)
	unvalidated.binding = privateBindingKey{}
	emptyBinding := bundle(t, "Binding-C", 0x45, "Envelope-C", 0x46)
	emptyBinding.bindingID = ""
	emptyEnvelope := bundle(t, "Binding-C", 0x45, "Envelope-C", 0x46)
	emptyEnvelope.envelopeID = ""
	for name, retained := range map[string]privateSyntheticKeyBundle{
		"unvalidated retained binding": unvalidated,
		"empty binding ID":             emptyBinding,
		"empty envelope ID":            emptyEnvelope,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newPrivateSyntheticKeyCatalog(active, retained)
			if err == nil {
				t.Fatal("invalid retained key bundle was accepted")
			}
			t.Logf("refusal: %v", err)
			if !errors.Is(err, errPrivateReplayUnavailable) {
				t.Fatalf("wrong refusal kind: %v", err)
			}
		})
	}
	if _, err := newPrivateSyntheticKeyCatalog(active, active); !errors.Is(err, errPrivateReplayUnavailable) {
		t.Fatalf("duplicate key pair refusal: %v", err)
	}
	first := bundle(t, "ab", 0x47, "c", 0x48)
	second := bundle(t, "a", 0x49, "bc", 0x4a)
	collisionFree, err := newPrivateSyntheticKeyCatalog(first, second)
	if err != nil {
		t.Fatalf("pairs that concatenate equally were refused: %v", err)
	}
	if got, err := collisionFree.original("a", "bc"); err != nil || got.bindingID != "a" || got.envelopeID != "bc" {
		t.Fatalf("second colliding pair lookup: %+v %v", got, err)
	}
}

func TestPrivateReplayProgressInvalidDeliveryRefusal(t *testing.T) {
	ctx := testCallerContext()
	service, raw, caller, keys, image := privateReplayServiceFixture(t)
	catalog, err := newPrivateSyntheticKeyCatalog(keys)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := reliablesubmit.OpenPrivateReplayProgressCustody(ctx, privateReplayTestRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	defer custody.Close()
	invalid := []byte(`{}`)
	t.Run("admit", func(t *testing.T) {
		state, projection, err := service.admitPrivateProgressReplay(ctx, custody, invalid, caller, catalog, image, 0)
		if err == nil {
			t.Fatal("invalid progress delivery was accepted")
		}
		t.Logf("refusal: %v", err)
		if state != reliablesubmit.FixtureProgressRefused || projection.Revision() != 0 ||
			!errors.Is(err, errPrivateReplayInvalidDelivery) {
			t.Fatalf("admit refusal state=%d revision=%d err=%v", state, projection.Revision(), err)
		}
	})
	t.Run("apply", func(t *testing.T) {
		state, projection, err := service.applyPrivateProgressReplay(ctx, custody, invalid, caller, catalog, 0,
			reliablesubmit.NewFixtureMutationRef([32]byte{1}), reliablesubmit.FixtureAssignRun{Run: reliablesubmit.NewFixtureRunRef([32]byte{2})})
		if err == nil {
			t.Fatal("invalid progress delivery was accepted")
		}
		t.Logf("refusal: %v", err)
		if state != reliablesubmit.FixtureProgressRefused || projection.Revision() != 0 ||
			!errors.Is(err, errPrivateReplayInvalidDelivery) {
			t.Fatalf("apply refusal state=%d revision=%d err=%v", state, projection.Revision(), err)
		}
	})
	t.Run("canceled apply", func(t *testing.T) {
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		state, projection, err := service.applyPrivateProgressReplay(canceled, custody, raw, caller, catalog, 32,
			reliablesubmit.NewFixtureMutationRef([32]byte{1}), reliablesubmit.FixtureAssignRun{Run: reliablesubmit.NewFixtureRunRef([32]byte{2})})
		if err == nil {
			t.Fatal("canceled apply was accepted")
		}
		t.Logf("refusal: %v", err)
		if state != reliablesubmit.FixtureProgressRefused || projection.Revision() != 0 || !errors.Is(err, errPrivateReplayUnavailable) {
			t.Fatalf("canceled apply state=%d revision=%d err=%v", state, projection.Revision(), err)
		}
	})
}

func TestPrivateReplayProgressErrorMapping(t *testing.T) {
	callbackErr := errors.New("progress callback failed")
	for _, test := range []struct {
		name  string
		state reliablesubmit.FixtureProgressDisposition
		err   error
		want  error
	}{
		{"conflict", reliablesubmit.FixtureProgressConflict, nil, errPrivateReplayConflict},
		{"write unknown", reliablesubmit.FixtureProgressWriteUnknown, nil, errPrivateReplayCommitUnknown},
		{"refused", reliablesubmit.FixtureProgressRefused, nil, errPrivateReplayUnavailable},
		{"stale without callback error", reliablesubmit.FixtureProgressStale, nil, nil},
		{"current without callback error", reliablesubmit.FixtureProgressCurrent, nil, nil},
		{"committed without callback error", reliablesubmit.FixtureProgressCommitted, nil, nil},
		{"current with callback error", reliablesubmit.FixtureProgressCurrent, callbackErr, errPrivateReplayUnavailable},
		{"committed with callback error", reliablesubmit.FixtureProgressCommitted, callbackErr, errPrivateReplayUnavailable},
		{"stale with callback error", reliablesubmit.FixtureProgressStale, callbackErr, errPrivateReplayUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := privateProgressError(test.state, test.err)
			if test.want == nil {
				if got != nil {
					t.Fatalf("unexpected error: %v", got)
				}
				return
			}
			if !errors.Is(got, test.want) {
				t.Fatalf("got %v, want %v", got, test.want)
			}
		})
	}
}

func TestPrivateReplayComposeDefaultsMissingInvocationSchema(t *testing.T) {
	for _, explicitEmpty := range []bool{false, true} {
		name := "absent"
		if explicitEmpty {
			name = "empty"
		}
		t.Run(name, func(t *testing.T) {
			service, raw, caller, keys, image := privateReplayServiceFixture(t)
			var document map[string]any
			if err := json.Unmarshal(raw, &document); err != nil {
				t.Fatal(err)
			}
			invocation := document["invocation"].(map[string]any)
			if _, present := invocation["schema_version"]; !present {
				t.Fatal("fixture lost its invocation schema version")
			}
			if explicitEmpty {
				invocation["schema_version"] = ""
			} else {
				delete(invocation, "schema_version")
			}
			withoutSchema, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			delivery, err := parsePrivateReplayDelivery(withoutSchema, caller)
			if err != nil {
				t.Fatal(err)
			}
			proposal, err := service.composePrivateSyntheticReplay(testCallerContext(), delivery, keys, image, 1)
			if err != nil {
				t.Fatalf("delivery with %s invocation schema was refused: %v", name, err)
			}
			if proposal.originalIntent.invocationSchema.present != explicitEmpty {
				t.Fatal("composer did not preserve original intent presence")
			}
		})
	}
}

func TestPrivateReplaySyntheticInvalidDeliveryRefusal(t *testing.T) {
	ctx := testCallerContext()
	service, _, caller, keys, image := privateReplayServiceFixture(t)
	custody, _ := openPrivateReplayTestCustody(t)
	defer custody.Close()
	catalog, err := newPrivateSyntheticKeyCatalog(keys)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.admitPrivateSyntheticReplay(ctx, custody, []byte(`{}`), caller, catalog, image)
	if err == nil {
		t.Fatal("invalid synthetic delivery was accepted")
	}
	t.Logf("refusal: %v", err)
	if !errors.Is(err, errPrivateReplayInvalidDelivery) || result.kind != 0 {
		t.Fatalf("invalid synthetic delivery kind=%d err=%v", result.kind, err)
	}
}

func TestPrivateReplayExistingClaimWithoutOriginalKeyRefuses(t *testing.T) {
	ctx := testCallerContext()
	service, raw, caller, keys, image := privateReplayServiceFixture(t)
	custody, _ := openPrivateReplayTestCustody(t)
	defer custody.Close()
	catalog, err := newPrivateSyntheticKeyCatalog(keys)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := service.admitPrivateSyntheticReplay(ctx, custody, raw, caller, catalog, image); err != nil || result.kind != privateReplayEstablished {
		t.Fatalf("establishment failed: kind=%d err=%v", result.kind, err)
	}
	rotated, err := newPrivateSyntheticKeyBundle("Binding-Rotated", bytes.Repeat([]byte{0x51}, 32),
		"Envelope-Rotated", bytes.Repeat([]byte{0x52}, 32))
	if err != nil {
		t.Fatal(err)
	}
	withoutOriginal, err := newPrivateSyntheticKeyCatalog(rotated)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.admitPrivateSyntheticReplay(ctx, custody, raw, caller, withoutOriginal, image)
	if err == nil {
		t.Fatal("retry without the original key was accepted")
	}
	t.Logf("refusal: %v", err)
	if !errors.Is(err, errPrivateReplayUnavailable) || result.kind != 0 {
		t.Fatalf("missing original key refusal kind=%d err=%v", result.kind, err)
	}
}

func privateReplayRulePrefillObjects(t *testing.T, root string) {
	t.Helper()
	objects := filepath.Join(root, "objects", "v1")
	for i := 0; i < 32; i++ {
		if err := os.WriteFile(filepath.Join(objects, fmt.Sprintf("%064d", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func privateReplayRuleTestFrozen(t *testing.T, service *Service, delivery privateReplayDelivery, keys privateSyntheticKeyBundle,
	image privateSyntheticImagePlacement, mutateIntent func(*privateReplayOriginalIntent)) reliablesubmit.PrivateReplayFrozen {
	t.Helper()
	ctx := testCallerContext()
	resolved, resolveErr := service.resolveExecutionForSubmit(ctx, delivery.request)
	if resolveErr != nil {
		t.Fatal(resolveErr)
	}
	assessment, err := buildReliableSubmitAdmissionBinding(resolved, delivery.family, keys.binding)
	if err != nil {
		t.Fatal(err)
	}
	changed := delivery
	if mutateIntent != nil {
		mutateIntent(&changed.originalIntent)
	}
	payload, err := encodePrivateReplayPayload(changed, resolved, assessment, image, keys.bindingID, keys.envelopeID, 1)
	if err != nil {
		t.Fatal(err)
	}
	frozen, err := reliablesubmit.NewPrivateReplayFrozen(delivery.refs.claimID, assessment.boundPlan, keys.storage, payload)
	if err != nil {
		t.Fatal(err)
	}
	return frozen
}

func TestPrivateReplaySyntheticAdmissionStorageFailuresAreUnavailable(t *testing.T) {
	t.Run("reserve", func(t *testing.T) {
		ctx := testCallerContext()
		service, raw, caller, keys, image := privateReplayServiceFixture(t)
		custody, _ := openPrivateReplayTestCustody(t)
		defer custody.Close()
		catalog, err := newPrivateSyntheticKeyCatalog(keys)
		if err != nil {
			t.Fatal(err)
		}
		delivery, err := parsePrivateReplayDelivery(raw, caller)
		if err != nil {
			t.Fatal(err)
		}
		frozen := privateReplayRuleTestFrozen(t, service, delivery, keys, image, nil)
		for i := 0; i < 32; i++ {
			if _, err := custody.ReserveSealUse(ctx, frozen); err != nil {
				t.Fatalf("reserve %d: %v", i, err)
			}
		}
		result, err := service.admitPrivateSyntheticReplay(ctx, custody, raw, caller, catalog, image)
		if err == nil {
			t.Fatal("reservation failure was accepted")
		}
		t.Logf("refusal: %v", err)
		if !errors.Is(err, errPrivateReplayUnavailable) || result.kind != 0 {
			t.Fatalf("reservation failure kind=%d err=%v", result.kind, err)
		}
	})
	t.Run("publish", func(t *testing.T) {
		ctx := testCallerContext()
		service, raw, caller, keys, image := privateReplayServiceFixture(t)
		custody, root := openPrivateReplayTestCustody(t)
		defer custody.Close()
		catalog, err := newPrivateSyntheticKeyCatalog(keys)
		if err != nil {
			t.Fatal(err)
		}
		privateReplayRulePrefillObjects(t, root)
		result, err := service.admitPrivateSyntheticReplay(ctx, custody, raw, caller, catalog, image)
		if err == nil {
			t.Fatal("publication failure was accepted")
		}
		t.Logf("refusal: %v", err)
		if !errors.Is(err, errPrivateReplayUnavailable) || result.kind != 0 {
			t.Fatalf("publication failure kind=%d err=%v", result.kind, err)
		}
	})
}

func TestPrivateReplayProgressAdmissionStorageFailuresAreUnavailable(t *testing.T) {
	openProgress := func(t *testing.T, root string) *reliablesubmit.PrivateReplayProgressCustody {
		t.Helper()
		custody, err := reliablesubmit.OpenPrivateReplayProgressCustody(testCallerContext(), root)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = custody.Close() })
		return custody
	}
	for _, tc := range []struct {
		name      string
		zeroImage bool
		phase     reliablesubmit.FixtureProgressPhase
	}{
		{"compose", true, reliablesubmit.FixturePendingBeforeAssignment},
		{"freeze", false, reliablesubmit.FixtureProgressPhase(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, raw, caller, keys, image := privateReplayServiceFixture(t)
			if tc.zeroImage {
				image = privateSyntheticImagePlacement{}
			}
			catalog, err := newPrivateSyntheticKeyCatalog(keys)
			if err != nil {
				t.Fatal(err)
			}
			custody := openProgress(t, privateReplayTestRoot(t))
			state, projection, err := service.admitPrivateProgressReplay(testCallerContext(), custody, raw, caller, catalog, image, tc.phase)
			if err == nil {
				t.Fatal("storage failure was accepted")
			}
			t.Logf("refusal: %v", err)
			if state != reliablesubmit.FixtureProgressRefused || projection.Revision() != 0 || !errors.Is(err, errPrivateReplayUnavailable) {
				t.Fatalf("storage failure state=%d revision=%d err=%v", state, projection.Revision(), err)
			}
		})
	}
	t.Run("reserve", func(t *testing.T) {
		ctx, cancel := context.WithCancel(testCallerContext())
		defer cancel()
		service, raw, caller, keys, image := privateReplayServiceFixture(t)
		catalog, err := newPrivateSyntheticKeyCatalog(keys)
		if err != nil {
			t.Fatal(err)
		}
		custody := openProgress(t, privateReplayTestRoot(t))
		delivery, err := parsePrivateReplayDelivery(raw, caller)
		if err != nil {
			t.Fatal(err)
		}
		proposal, err := service.composePrivateSyntheticReplay(ctx, delivery, keys, image, 2)
		if err != nil {
			t.Fatal(err)
		}
		lookup, err := custody.LookupProgressOriginal(ctx, delivery.refs.claimID)
		if err != nil || !lookup.Absent() {
			t.Fatalf("fresh progress lookup: absent=%v err=%v", lookup.Absent(), err)
		}
		frozen, err := custody.FreezeProgressOriginal(ctx, lookup, reliablesubmit.FixturePendingBeforeAssignment,
			proposal.progressPlan, keys.storage, proposal.progressInput)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 32; i++ {
			if _, err := custody.ReserveProgressSealUse(ctx, frozen); err != nil {
				t.Fatalf("reserve %d: %v", i, err)
			}
		}
		state, projection, err := service.admitPrivateProgressReplay(ctx, custody, raw, caller, catalog, image,
			reliablesubmit.FixturePendingBeforeAssignment)
		if err == nil {
			t.Fatal("reservation failure was accepted")
		}
		t.Logf("refusal: %v", err)
		if state != reliablesubmit.FixtureProgressRefused || projection.Revision() != 0 || !errors.Is(err, errPrivateReplayUnavailable) {
			t.Fatalf("reservation failure state=%d revision=%d err=%v", state, projection.Revision(), err)
		}
	})
	t.Run("publish", func(t *testing.T) {
		service, raw, caller, keys, image := privateReplayServiceFixture(t)
		catalog, err := newPrivateSyntheticKeyCatalog(keys)
		if err != nil {
			t.Fatal(err)
		}
		root := privateReplayTestRoot(t)
		custody := openProgress(t, root)
		privateReplayRulePrefillObjects(t, root)
		state, projection, err := service.admitPrivateProgressReplay(testCallerContext(), custody, raw, caller, catalog, image,
			reliablesubmit.FixturePendingBeforeAssignment)
		if err == nil {
			t.Fatal("publication failure was accepted")
		}
		t.Logf("refusal: %v", err)
		if state != reliablesubmit.FixtureProgressRefused || projection.Revision() != 0 || !errors.Is(err, errPrivateReplayUnavailable) {
			t.Fatalf("publication failure state=%d revision=%d err=%v", state, projection.Revision(), err)
		}
	})
}

func TestPrivateReplaySyntheticStoredOriginalVerificationFailureIsUnavailable(t *testing.T) {
	ctx := testCallerContext()
	service, raw, caller, keys, image := privateReplayServiceFixture(t)
	delivery, err := parsePrivateReplayDelivery(raw, caller)
	if err != nil {
		t.Fatal(err)
	}
	frozen := privateReplayRuleTestFrozen(t, service, delivery, keys, image, func(intent *privateReplayOriginalIntent) {
		intent.outputID = "different-output"
	})
	custody, _ := openPrivateReplayTestCustody(t)
	defer custody.Close()
	grant, err := custody.ReserveSealUse(ctx, frozen)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := custody.PublishSealedSynthetic(ctx, frozen, grant)
	if err != nil {
		t.Fatal(err)
	}
	if _, created, err := custody.EstablishSyntheticClaim(ctx, frozen, publication); err != nil || !created {
		t.Fatalf("sealed invalid original establishment: created=%v err=%v", created, err)
	}
	catalog, err := newPrivateSyntheticKeyCatalog(keys)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.admitPrivateSyntheticReplay(ctx, custody, raw, caller, catalog, image)
	if err == nil {
		t.Fatal("stored original with an inconsistent intent was accepted")
	}
	t.Logf("refusal: %v", err)
	if !errors.Is(err, errPrivateReplayUnavailable) || result.kind != 0 {
		t.Fatalf("inconsistent stored original kind=%d err=%v", result.kind, err)
	}
}

func TestPrivateReplayConcurrentChangedOriginalIsConflict(t *testing.T) {
	ctx := testCallerContext()
	service, raw, caller, keys, image := privateReplayServiceFixture(t)
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	document["invocation"].(map[string]any)["argv"] = []string{"changed"}
	changed, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	custody, _ := openPrivateReplayTestCustody(t)
	defer custody.Close()
	catalog, err := newPrivateSyntheticKeyCatalog(keys)
	if err != nil {
		t.Fatal(err)
	}
	rendezvous := newPrivateReplayClaimRendezvous(2)
	defer rendezvous.uninstall()
	type result struct {
		kind privateReplayResultKind
		err  error
	}
	results := make(chan result, 2)
	for _, input := range [][]byte{raw, changed} {
		input := input
		rendezvous.start(func() {
			got, err := service.admitPrivateSyntheticReplay(ctx, custody, input, caller, catalog, image)
			results <- result{got.kind, err}
		})
	}
	incomplete := rendezvous.releaseAndWait(t)
	close(results)
	if incomplete != "" {
		t.Fatal(incomplete)
	}
	counts := map[privateReplayResultKind]int{}
	for got := range results {
		if got.err != nil {
			t.Logf("refusal: %v", got.err)
			if !errors.Is(got.err, errPrivateReplayConflict) || got.kind != privateReplayConflict {
				t.Fatalf("changed concurrent intent kind=%d err=%v", got.kind, got.err)
			}
		}
		counts[got.kind]++
	}
	if counts[privateReplayEstablished] != 1 || counts[privateReplayConflict] != 1 || len(counts) != 2 {
		t.Fatalf("concurrent changed-intent classifications: %v", counts)
	}
}

func TestPrivateReplayIntentRefusesInvalidCallerFactAndDerivation(t *testing.T) {
	const validURI = "spiffe://execution.internal/operator/local"
	valid, err := newSyntheticCallerFact(validURI)
	if err != nil {
		t.Fatal(err)
	}
	invalidFact := valid
	invalidFact.valid = false
	invalidURI := valid
	invalidURI.canonicalURI = "not-a-spiffe-uri"
	for name, caller := range map[string]syntheticCallerFact{
		"invalid caller fact":              invalidFact,
		"caller URI refused by derivation": invalidURI,
	} {
		t.Run(name, func(t *testing.T) {
			raw := privateReplayRuleDocument(t, nil)
			_, err := parsePrivateReplayDelivery(raw, caller)
			if err == nil {
				t.Fatal("invalid caller was accepted")
			}
			t.Logf("refusal: %v", err)
			if !errors.Is(err, errPrivateReplayInvalidDelivery) {
				t.Fatalf("wrong refusal kind: %v", err)
			}
		})
	}
}

func TestPrivateReplayRuleRequiredStringRefusesNonString(t *testing.T) {
	value, ok := privateRequiredString(map[string]any{"key": 1}, "key", 8)
	if ok || value != "" {
		t.Fatalf("non-string required string was accepted: value=%q ok=%v", value, ok)
	}
	t.Logf("refusal: required string rejected non-string value")
}

func TestPrivateReplayRuleOptionalStringRefusesOverLimit(t *testing.T) {
	value := strings.Repeat("a", 11)
	presence, ok := privateOptionalString(map[string]any{"key": value}, "key", 10)
	if ok || presence.present {
		t.Fatalf("over-limit optional string was accepted: %+v ok=%v", presence, ok)
	}
	t.Logf("refusal: optional string rejected over-limit value")
	presence, ok = privateOptionalString(map[string]any{"key": strings.Repeat("a", 10)}, "key", 10)
	if !ok || !presence.present || presence.value != strings.Repeat("a", 10) {
		t.Fatalf("boundary optional string was refused: %+v ok=%v", presence, ok)
	}
}

func TestPrivateReplayRuleRequiredUintRefusesOverflow(t *testing.T) {
	value, ok := privateRequiredUint(map[string]any{"n": privateJSONNumber("4294967296")}, "n", 0, 4294967295)
	if ok {
		t.Fatalf("overflowing number was accepted: %d", value)
	}
	t.Logf("refusal: required uint rejected overflowing number")
}

func TestPrivateReplayJSONParserRefusesDepthOverEight(t *testing.T) {
	parser := privateJSONParser{raw: []byte("1")}
	_, err := parser.value(9)
	if err == nil {
		t.Fatal("depth nine was accepted")
	}
	t.Logf("refusal: %v", err)
	if !errors.Is(err, errPrivateReplayInvalidDelivery) {
		t.Fatalf("wrong refusal kind: %v", err)
	}
	parser = privateJSONParser{raw: []byte("1")}
	if _, err := parser.value(8); err != nil {
		t.Fatalf("depth eight was refused: %v", err)
	}
}

func TestPrivateReplayJSONParserRefusesTooManyNodes(t *testing.T) {
	var raw strings.Builder
	raw.WriteByte('{')
	for i := 0; i < 32768; i++ {
		if i > 0 {
			raw.WriteByte(',')
		}
		fmt.Fprintf(&raw, `"k%d":0`, i)
	}
	raw.WriteByte('}')
	parser := privateJSONParser{raw: []byte(raw.String())}
	if _, err := parser.value(1); err == nil {
		t.Fatal("32768 member values were accepted")
	} else {
		t.Logf("refusal: %v", err)
		if !errors.Is(err, errPrivateReplayInvalidDelivery) {
			t.Fatalf("wrong refusal kind: %v", err)
		}
	}
}

func TestPrivateReplayJSONNumberRefusesTrailingCharacters(t *testing.T) {
	parser := privateJSONParser{raw: []byte("1e2")}
	value, err := parser.number()
	if err == nil {
		t.Fatalf("number with trailing character was accepted: %q", value)
	}
	t.Logf("refusal: %v", err)
	if !errors.Is(err, errPrivateReplayInvalidDelivery) {
		t.Fatalf("wrong refusal kind: %v", err)
	}
}

func TestPrivateReplayJSONArrayRefusesMoreThan8192Elements(t *testing.T) {
	raw := "[" + strings.TrimSuffix(strings.Repeat("0,", 8193), ",") + "]"
	parser := privateJSONParser{raw: []byte(raw)}
	if _, err := parser.value(1); err == nil {
		t.Fatal("8193 array elements were accepted")
	} else {
		t.Logf("refusal: %v", err)
		if !errors.Is(err, errPrivateReplayInvalidDelivery) {
			t.Fatalf("wrong refusal kind: %v", err)
		}
	}
}

func TestPrivateReplayJSONStringRefusesMissingOpeningQuote(t *testing.T) {
	parser := privateJSONParser{raw: []byte(`x"`)}
	value, err := parser.string()
	if err == nil {
		t.Fatalf("string without opening quote was accepted: %q", value)
	}
	t.Logf("refusal: %v", err)
	if !errors.Is(err, errPrivateReplayInvalidDelivery) {
		t.Fatalf("wrong refusal kind: %v", err)
	}
}

func TestPrivateReplayJSONStringRefusesDecodedValueOverLimit(t *testing.T) {
	raw := []byte(`"` + strings.Repeat("a", 262144) + `\n"`)
	parser := privateJSONParser{raw: raw}
	if _, err := parser.string(); err == nil {
		t.Fatal("decoded string over 262144 bytes was accepted")
	} else {
		t.Logf("refusal: %v", err)
		if !errors.Is(err, errPrivateReplayInvalidDelivery) {
			t.Fatalf("wrong refusal kind: %v", err)
		}
	}
}

func TestPrivateReplayIncomingIntentRefusesUnencodableOriginal(t *testing.T) {
	delivery := privateReplayDelivery{originalIntent: privateReplayOriginalIntent{
		outerSchema: strings.Repeat("a", 65),
	}}
	canonical, err := privateIncomingIntent(delivery)
	if err == nil {
		t.Fatal("unencodable original intent was accepted")
	}
	t.Logf("refusal: %v", err)
	if canonical != nil || !errors.Is(err, errPrivateReplayInvalidDelivery) {
		t.Fatalf("refusal canonical=%v err=%v", canonical, err)
	}
}

func TestPrivateReplayProgressOriginalVerificationRefusesInvalidView(t *testing.T) {
	_, _, _, keys, _ := privateReplayServiceFixture(t)
	match, err := verifyPrivateProgressOriginal(&reliablesubmit.ProgressOriginalView{}, keys)
	if err == nil {
		t.Fatal("invalid progress view was accepted")
	}
	t.Logf("refusal: %v", err)
	if !errors.Is(err, errPrivateReplayUnavailable) {
		t.Fatalf("wrong refusal kind: %v", err)
	}
	_ = match
}

func TestPrivateReplayProgressOriginalKeysRefusesMissingKeyIDs(t *testing.T) {
	_, _, _, keys, _ := privateReplayServiceFixture(t)
	catalog, err := newPrivateSyntheticKeyCatalog(keys)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := progressOriginalKeys(reliablesubmit.ProgressLookup{}, catalog)
	if err == nil {
		t.Fatal("missing progress original key IDs were accepted")
	}
	t.Logf("refusal: %v", err)
	if !errors.Is(err, errPrivateReplayUnavailable) || bundle.bindingID != "" {
		t.Fatalf("missing key IDs bundle=%+v err=%v", bundle, err)
	}
}

func TestPrivateReplayProgressEncoderRefusesUnreadableFieldKind(t *testing.T) {
	var encoder privateReplayEncoder
	fields := []reliablesubmit.ProgressOriginalField{{}}
	encoded := encodeProgressOriginalObject(&encoder, fields)
	if encoded != nil || encoder.err == nil {
		t.Fatalf("unreadable field kind was accepted: encoded=%v err=%v", encoded, encoder.err)
	}
	t.Logf("refusal: %v", encoder.err)
	if !errors.Is(encoder.err, errPrivateReplayUnavailable) {
		t.Fatalf("wrong refusal kind: %v", encoder.err)
	}
}

func TestPrivateReplayComposeRefusesInvalidKeyStorage(t *testing.T) {
	service, raw, caller, keys, image := privateReplayServiceFixture(t)
	delivery, err := parsePrivateReplayDelivery(raw, caller)
	if err != nil {
		t.Fatal(err)
	}
	broken := keys
	broken.storage = reliablesubmit.PrivateReplayKeys{}
	proposal, err := service.composePrivateSyntheticReplay(testCallerContext(), delivery, broken, image, 1)
	if err == nil {
		t.Fatal("invalid key storage was accepted")
	}
	t.Logf("refusal: %v", err)
	if !errors.Is(err, errPrivateReplayUnavailable) {
		t.Fatalf("wrong refusal kind: %v", err)
	}
	_ = proposal
}

func TestPrivateReplayComposeRefusesNormalizedInvocationSchemaMismatch(t *testing.T) {
	service, raw, caller, keys, image := privateReplayServiceFixture(t)
	delivery, err := parsePrivateReplayDelivery(raw, caller)
	if err != nil {
		t.Fatal(err)
	}
	delivery.request.Invocation.SchemaVersion = " "
	proposal, err := service.composePrivateSyntheticReplay(testCallerContext(), delivery, keys, image, 1)
	if err == nil {
		t.Fatal("whitespace invocation schema mismatch was accepted")
	}
	t.Logf("refusal: %v", err)
	if !errors.Is(err, errPrivateReplayUnavailable) {
		t.Fatalf("wrong refusal kind: %v", err)
	}
	_ = proposal
}

func TestPrivateReplaySyntheticLoadErrorPrecedesResolver(t *testing.T) {
	service, raw, caller, keys, image := privateReplayServiceFixture(t)
	calls := 0
	transport := service.arsClient.client.Transport
	service.arsClient.client.Transport = resolvedPlanRoundTripper(func(request *http.Request) (*http.Response, error) {
		calls++
		return transport.RoundTrip(request)
	})
	custody, _ := openPrivateReplayTestCustody(t)
	if err := custody.Close(); err != nil {
		t.Fatal(err)
	}
	catalog, err := newPrivateSyntheticKeyCatalog(keys)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.admitPrivateSyntheticReplay(testCallerContext(), custody, raw, caller, catalog, image)
	if err == nil {
		t.Fatal("claim load failure was accepted")
	}
	t.Logf("refusal: %v", err)
	if !errors.Is(err, errPrivateReplayUnavailable) || result.kind != 0 || calls != 0 {
		t.Fatalf("load failure resolved the request: kind=%d calls=%d err=%v", result.kind, calls, err)
	}
}

func TestPrivateReplayComposeRefusesInvalidPreconditionsBeforeResolver(t *testing.T) {
	for name, mutate := range map[string]func(*privateReplayDelivery, *privateSyntheticKeyBundle, *privateSyntheticImagePlacement, *byte){
		"invalid claim ID": func(delivery *privateReplayDelivery, _ *privateSyntheticKeyBundle, _ *privateSyntheticImagePlacement, _ *byte) {
			delivery.refs = reliableSubmitClaimRefs{}
		},
		"unvalidated family": func(delivery *privateReplayDelivery, _ *privateSyntheticKeyBundle, _ *privateSyntheticImagePlacement, _ *byte) {
			delivery.family = reliableBindingFamily{}
		},
		"unvalidated binding key": func(_ *privateReplayDelivery, keys *privateSyntheticKeyBundle, _ *privateSyntheticImagePlacement, _ *byte) {
			keys.binding = privateBindingKey{}
		},
		"image without issuer": func(_ *privateReplayDelivery, _ *privateSyntheticKeyBundle, image *privateSyntheticImagePlacement, _ *byte) {
			image.issuer = ""
		},
		"other scope": func(_ *privateReplayDelivery, _ *privateSyntheticKeyBundle, _ *privateSyntheticImagePlacement, scope *byte) {
			*scope = 3
		},
	} {
		t.Run(name, func(t *testing.T) {
			service, raw, caller, keys, image := privateReplayServiceFixture(t)
			delivery, err := parsePrivateReplayDelivery(raw, caller)
			if err != nil {
				t.Fatal(err)
			}
			scope := byte(1)
			mutate(&delivery, &keys, &image, &scope)
			calls := 0
			transport := service.arsClient.client.Transport
			service.arsClient.client.Transport = resolvedPlanRoundTripper(func(request *http.Request) (*http.Response, error) {
				calls++
				return transport.RoundTrip(request)
			})
			proposal, err := service.composePrivateSyntheticReplay(testCallerContext(), delivery, keys, image, scope)
			if err == nil {
				t.Fatal("invalid compose precondition was accepted")
			}
			t.Logf("refusal: %v", err)
			if !errors.Is(err, errPrivateReplayUnavailable) || calls != 0 {
				t.Fatalf("precondition failure resolved the request: calls=%d err=%v", calls, err)
			}
			_ = proposal
		})
	}
}
