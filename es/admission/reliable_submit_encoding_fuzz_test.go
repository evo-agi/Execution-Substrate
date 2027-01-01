package admission

// Fuzz tests for the private reliable-submit binding encoding and the private
// reliable request parser.
//
// For the binding bytes the statements checked are:
//   - no input makes the binding producer, measurer or encoder panic, hang,
//     or allocate out of proportion to the input and the canonical limit;
//   - written binding bytes are accepted by the PlanBinding/BoundPlan reader
//     and repeated production gives the same value;
//   - one canonical form per value: the same request gives the same canonical
//     bytes, map insertion order does not matter, and nil and empty collections
//     have the same zero-count encoding as the owning document says
//     (submit_idempotency_correlation_and_recovery.md: "Nil and empty
//     collections have the same zero-count concrete encoding");
//   - statement 4 for a written file does not apply to the PB1 binding alone:
//     the binding is an opaque equality token with no production decoder in
//     reliable_submit_binding*.go; the stored-file reader compares its exact
//     bytes, which the stored-form test covers;
//   - every counting field of the request structs affects the bytes, walked
//     with reflect, with the non-counting fields and why listed below.
//
// For reliable_submit_contract.go the statements checked are:
//   - parseValidatedReliableSubmitRequest never panics, hangs or allocates out
//     of proportion to its input;
//   - the submit-key encoding has one canonical form, as the owning document
//     says: "The raw 43-character canonical base64url submit key is decoded
//     transiently to 32 bytes";
//   - the same request gives the same validated value and the same hashed
//     safe references each time, and caller/key changes change the hashed
//     references; the parser has no production writer and no stored file, so
//     statements 2 and 4 for a written format do not apply to it. Statement 3
//     holds for the canonical base64url key encoding; the JSON request reader
//     also accepts duplicate keys, case aliases and invalid UTF-8 bytes that
//     encoding/json replaces, and no owning sentence says that second form is
//     intentional, so the JSON one-form check is left out and those inputs are
//     described in the report.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	"execution-substrate/es/admission/internal/reliablesubmit"
)

func testStoredFormFuzzFuzzing() bool {
	flagValue := flag.Lookup("test.fuzz")
	return flagValue != nil && flagValue.Value.String() != ""
}

func testStoredFormFuzzAllocatedBytes() uint64 {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.TotalAlloc
}

func testStoredFormFuzzMountArchive() ([]byte, error) {
	body := []byte("configuration")
	var archive bytes.Buffer
	gzipWriter := gzip.NewWriter(&archive)
	tarWriter := tar.NewWriter(gzipWriter)
	entries := []struct {
		name     string
		body     []byte
		typeflag byte
		mode     int64
	}{
		{"config.txt", body, tar.TypeReg, 0o644},
		{"empty.txt", nil, tar.TypeReg, 0o600},
		{"dir", nil, tar.TypeDir, 0o755},
	}
	for _, entry := range entries {
		header := &tar.Header{Name: entry.name, Typeflag: entry.typeflag, Mode: entry.mode}
		if entry.typeflag == tar.TypeReg {
			header.Size = int64(len(entry.body))
		}
		if err := tarWriter.WriteHeader(header); err != nil {
			return nil, err
		}
		if len(entry.body) > 0 {
			if _, err := tarWriter.Write(entry.body); err != nil {
				return nil, err
			}
		}
	}
	if err := tarWriter.Close(); err != nil {
		return nil, err
	}
	if err := gzipWriter.Close(); err != nil {
		return nil, err
	}
	return archive.Bytes(), nil
}

func testStoredFormFuzzValidResolved() (resolvedExecution, error) {
	artifactDigest := "sha256:" + strings.Repeat("a", 64)
	vault := resolvedWorkloadVaultPlan{mode: "vault_identity_jwt", address: "https://v", authMount: "jwt", authRole: "r", jwtAudience: "v"}
	resolved := resolvedExecution{
		plan: resolvedExecutionPlan{
			requestSchemaVersion:    "v1",
			invocationSchemaVersion: "v1",
			mode:                    ExecutionModeAsync,
			timeoutSeconds:          0,
			resources:               resolvedTaskResources{cpu: 10, memoryMB: 128},
			runtimeProfile:          resolvedRuntimeProfile{name: runtimeProfileDefaultStaticScript, image: "example:tag"},
			artifactDigest:          artifactDigest,
			payloadDigest:           digestBytes([]byte("P")),
			derivationSpecDigest:    "sha256:" + strings.Repeat("b", 64),
			outputID:                "output",
			runtimeCommand:          newResolvedRuntimeCommand(nil, 0),
			semanticEnvironment: map[string]string{
				"EXEC_ARTIFACT_DIGEST":             artifactDigest,
				"EXEC_WORK_DIR":                    "/execution/run/work",
				"SERVICE_ID":                       "execution",
				"VAULT_ADDR":                       "https://v",
				"EXEC_WORKLOAD_VAULT_AUTH_MODE":    "vault_identity_jwt",
				"EXEC_WORKLOAD_VAULT_AUTH_MOUNT":   "jwt",
				"EXEC_WORKLOAD_VAULT_AUTH_ROLE":    "r",
				"EXEC_WORKLOAD_VAULT_JWT_AUDIENCE": "v",
			},
			networkAccess: false,
			authority: resolvedAuthorityPlan{
				runtimeProfileName:            runtimeProfileDefaultStaticScript,
				workloadVault:                 vault,
				workloadZoneVaultConfigDigest: "sha256:" + strings.Repeat("c", 64),
			},
			runtimeSupportDigest:     digestBytes([]byte("S")),
			runtimeIdentityTmpfsSize: 1 << 20,
			jobEnvelope:              defaultResolvedJobEnvelope(),
		},
		material: resolvedExecutionMaterial{
			payloadBytes:        []byte("P"),
			runtimeSupportBytes: []byte("S"),
		},
		host: hostMaterializationContext{
			stagingRootDir: "/stage",
			owner:          executionPlatformStateOwner{UID: 0, GID: 0},
			spireSourceDir: "/spire",
			datacenter:     "dc",
		},
		custodyPlacement: resolvedCustodyPlacement{stagingRootDir: "/stage", resultsRootDir: "/result"},
	}
	archiveBytes, err := testStoredFormFuzzMountArchive()
	if err != nil {
		return resolvedExecution{}, err
	}
	parsed, _, _, err := validateRuntimeMountArchiveWithinBudgets(archiveBytes, maxRuntimeMountBytes,
		maxRuntimeMountTotalBytes, maxRuntimeMountStreamBytes, maxRuntimeMountTotalStreamBytes, maxRuntimeMountEntries, nil)
	if err != nil {
		return resolvedExecution{}, err
	}
	resolved.plan.mounts = []resolvedMountPlan{{
		artifactDigest: artifactDigest, verifiedArtifactDigest: artifactDigest,
		payloadDigest: digestBytes(archiveBytes), targetPath: "/execution/mounts/config", readOnly: true,
	}}
	resolved.material.mounts = []validatedMountArchive{parsed}
	return resolved, nil
}

func testStoredFormFuzzSyntheticResolved() resolvedExecution {
	artifactDigest := "sha256:" + strings.Repeat("d", 64)
	first := resolvedMountPlan{
		privateExecutionValue:  privateExecutionValue{},
		artifactDigest:         artifactDigest,
		verifiedArtifactDigest: artifactDigest,
		payloadDigest:          "sha256:" + strings.Repeat("e", 64),
		targetPath:             "/execution/mounts/one",
		readOnly:               true,
	}
	second := first
	second.targetPath = "/execution/mounts/two"
	firstArchive := validatedMountArchive{
		privateExecutionValue: privateExecutionValue{},
		compressedBytes:       []byte("compressed-one"),
		entries: []validatedMountEntry{
			{privateExecutionValue: privateExecutionValue{}, name: "regular", directory: false, mode: 0o644, contents: []byte("regular-body")},
			{privateExecutionValue: privateExecutionValue{}, name: "empty", directory: false, mode: 0o600, contents: []byte{}},
			{privateExecutionValue: privateExecutionValue{}, name: "dir", directory: true, mode: 0o755},
		},
	}
	secondArchive := firstArchive
	secondArchive.compressedBytes = []byte("compressed-two")
	secondArchive.entries = append([]validatedMountEntry(nil), firstArchive.entries...)
	return resolvedExecution{
		privateExecutionValue: privateExecutionValue{},
		plan: resolvedExecutionPlan{
			privateExecutionValue:   privateExecutionValue{},
			requestSchemaVersion:    "request-schema",
			invocationSchemaVersion: "invocation-schema",
			mode:                    ExecutionModeAsync,
			timeoutSeconds:          17,
			resources:               resolvedTaskResources{privateExecutionValue: privateExecutionValue{}, cpu: 11, memoryMB: 131},
			runtimeProfile: resolvedRuntimeProfile{privateExecutionValue: privateExecutionValue{},
				name: runtimeProfileControlPlaneNormalShell, image: "example:profile"},
			artifactDigest:       artifactDigest,
			payloadDigest:        "sha256:" + strings.Repeat("f", 64),
			derivationSpecDigest: "sha256:" + strings.Repeat("1", 64),
			outputID:             "output-id",
			runtimeCommand: resolvedRuntimeCommand{privateExecutionValue: privateExecutionValue{},
				executable: "/execution/runtime", arguments: []string{"arg-one", "arg-two"}},
			semanticEnvironment: map[string]string{"ENV_ONE": "value-one", "ENV_TWO": "value-two"},
			mounts:              []resolvedMountPlan{first, second},
			networkAccess:       true,
			authority: resolvedAuthorityPlan{
				privateExecutionValue: privateExecutionValue{},
				runtimeProfileName:    runtimeProfileControlPlaneNormalShell,
				codexCredential: resolvedCodexCredentialLocation{
					privateExecutionValue: privateExecutionValue{},
					applicable:            true,
					cliPath:               "/opt/codex",
					credentialSource:      "workload_vault",
					vaultSecretPath:       "secret/data/codex",
					vaultSecretField:      "token",
				},
				workloadVault: resolvedWorkloadVaultPlan{privateExecutionValue: privateExecutionValue{},
					mode: "vault_identity_jwt", address: "https://vault.example", authMount: "jwt", authRole: "role", jwtAudience: "audience"},
				workloadZoneVaultConfigDigest: "sha256:" + strings.Repeat("2", 64),
				trustMaterial:                 stagedWorkloadTrustMaterial{vaultCACert: true, workloadTLSBundle: true},
			},
			runtimeSupportDigest:     "sha256:" + strings.Repeat("3", 64),
			runtimeIdentityTmpfsSize: 2 << 20,
			jobEnvelope: resolvedJobEnvelope{
				privateExecutionValue: privateExecutionValue{},
				jobType:               "batch",
				groupName:             "group",
				groupCount:            1,
				taskName:              "task",
				driver:                "docker",
				user:                  "0:0",
				privileged:            false,
				securityOptions:       []string{"no-new-privileges"},
				restartPolicy: resolvedRestartPolicy{privateExecutionValue: privateExecutionValue{},
					attempts: 2, mode: "fail", interval: 3, delay: 4},
				reschedulePolicy: resolvedReschedulePolicy{privateExecutionValue: privateExecutionValue{},
					attempts: 5, unlimited: false, delay: 6, delayFunction: "constant", maxDelay: 7},
			},
		},
		material: resolvedExecutionMaterial{
			privateExecutionValue: privateExecutionValue{},
			payloadBytes:          []byte("payload-body"),
			runtimeSupportBytes:   []byte("support-body"),
			mounts:                []validatedMountArchive{firstArchive, secondArchive},
			trust: resolvedTrustMaterial{privateExecutionValue: privateExecutionValue{},
				vaultCACertBytes: []byte("vault-ca"), workloadTLSBundleBytes: []byte("tls-bundle")},
		},
		host: hostMaterializationContext{
			privateExecutionValue: privateExecutionValue{}, stagingRootDir: "/stage", owner: executionPlatformStateOwner{UID: 10, GID: 20},
			spireSourceDir: "/spire", datacenter: "dc",
		},
		custodyPlacement: resolvedCustodyPlacement{privateExecutionValue: privateExecutionValue{}, stagingRootDir: "/stage", resultsRootDir: "/result"},
		provenanceRecord: "provenance",
		trustSubjects:    []admittedTrustSubject{{}},
	}
}

func testStoredFormFuzzLeafPaths(typ reflect.Type, prefix string, skip map[string]bool) []string {
	if typ.Kind() != reflect.Struct || typ.PkgPath() != "execution-substrate/es/admission" {
		return []string{prefix}
	}
	var paths []string
	for index := 0; index < typ.NumField(); index++ {
		field := typ.Field(index)
		fieldPath := prefix + "." + field.Name
		if skip[fieldPath] {
			paths = append(paths, fieldPath)
			continue
		}
		fieldType := field.Type
		switch fieldType.Kind() {
		case reflect.Struct:
			paths = append(paths, testStoredFormFuzzLeafPaths(fieldType, fieldPath, skip)...)
		case reflect.Slice:
			paths = append(paths, fieldPath)
			if fieldType.Elem().Kind() == reflect.Struct {
				paths = append(paths, testStoredFormFuzzLeafPaths(fieldType.Elem(), fieldPath+"[]", skip)...)
			}
		default:
			paths = append(paths, fieldPath)
		}
	}
	return paths
}

func testStoredFormFuzzBindingMutate(resolved *resolvedExecution, path string, content []byte) bool {
	text := string(content)
	stringValue := func(pointer *string) {
		next := text
		if next == *pointer {
			next = *pointer + "x"
		}
		*pointer = next
	}
	bytesValue := func(pointer *[]byte) {
		next := append([]byte(nil), content...)
		if bytes.Equal(next, *pointer) {
			next = append(next, 0x5a)
		}
		*pointer = next
	}
	intValue := func(pointer *int) {
		step := 1 + len(content)
		next := *pointer + step
		if next == *pointer {
			next = *pointer - 1
		}
		*pointer = next
	}
	int64Value := func(pointer *int64) {
		step := int64(1 + len(content))
		next := *pointer + step
		if next == *pointer {
			next = *pointer - 1
		}
		*pointer = next
	}
	boolValue := func(pointer *bool) {
		next := len(content) > 0 && content[0]&1 == 1
		if next == *pointer {
			next = !*pointer
		}
		*pointer = next
	}
	stringsValue := func(pointer *[]string) {
		*pointer = append(*pointer, text)
	}
	mapValue := func(pointer *map[string]string) {
		if *pointer == nil {
			*pointer = map[string]string{}
		}
		key := "fuzz_key"
		for suffix := 0; ; suffix++ {
			if _, exists := (*pointer)[key]; !exists {
				break
			}
			key = "fuzz_key_" + strings.Repeat("x", suffix+1)
		}
		(*pointer)[key] = text
	}
	switch path {
	case "resolvedExecution.plan.requestSchemaVersion":
		stringValue(&resolved.plan.requestSchemaVersion)
	case "resolvedExecution.plan.invocationSchemaVersion":
		stringValue(&resolved.plan.invocationSchemaVersion)
	case "resolvedExecution.plan.mode":
		next := ExecutionMode(content)
		if next == resolved.plan.mode {
			next = resolved.plan.mode + "x"
		}
		resolved.plan.mode = next
	case "resolvedExecution.plan.timeoutSeconds":
		intValue(&resolved.plan.timeoutSeconds)
	case "resolvedExecution.plan.resources.cpu":
		intValue(&resolved.plan.resources.cpu)
	case "resolvedExecution.plan.resources.memoryMB":
		intValue(&resolved.plan.resources.memoryMB)
	case "resolvedExecution.plan.runtimeProfile.name":
		stringValue(&resolved.plan.runtimeProfile.name)
	case "resolvedExecution.plan.runtimeProfile.image":
		stringValue(&resolved.plan.runtimeProfile.image)
	case "resolvedExecution.plan.artifactDigest":
		stringValue(&resolved.plan.artifactDigest)
	case "resolvedExecution.plan.payloadDigest":
		stringValue(&resolved.plan.payloadDigest)
	case "resolvedExecution.plan.derivationSpecDigest":
		stringValue(&resolved.plan.derivationSpecDigest)
	case "resolvedExecution.plan.outputID":
		stringValue(&resolved.plan.outputID)
	case "resolvedExecution.plan.runtimeCommand.executable":
		stringValue(&resolved.plan.runtimeCommand.executable)
	case "resolvedExecution.plan.runtimeCommand.arguments":
		stringsValue(&resolved.plan.runtimeCommand.arguments)
	case "resolvedExecution.plan.semanticEnvironment":
		mapValue(&resolved.plan.semanticEnvironment)
	case "resolvedExecution.plan.mounts":
		if len(resolved.plan.mounts) >= 2 {
			resolved.plan.mounts[0], resolved.plan.mounts[1] = resolved.plan.mounts[1], resolved.plan.mounts[0]
		} else if len(resolved.plan.mounts) == 1 {
			resolved.plan.mounts = append(resolved.plan.mounts, resolved.plan.mounts[0])
		}
	case "resolvedExecution.plan.mounts[].artifactDigest":
		stringValue(&resolved.plan.mounts[0].artifactDigest)
	case "resolvedExecution.plan.mounts[].verifiedArtifactDigest":
		stringValue(&resolved.plan.mounts[0].verifiedArtifactDigest)
	case "resolvedExecution.plan.mounts[].payloadDigest":
		stringValue(&resolved.plan.mounts[0].payloadDigest)
	case "resolvedExecution.plan.mounts[].targetPath":
		stringValue(&resolved.plan.mounts[0].targetPath)
	case "resolvedExecution.plan.mounts[].readOnly":
		boolValue(&resolved.plan.mounts[0].readOnly)
	case "resolvedExecution.plan.networkAccess":
		boolValue(&resolved.plan.networkAccess)
	case "resolvedExecution.plan.authority.runtimeProfileName":
		stringValue(&resolved.plan.authority.runtimeProfileName)
	case "resolvedExecution.plan.authority.codexCredential.applicable":
		boolValue(&resolved.plan.authority.codexCredential.applicable)
	case "resolvedExecution.plan.authority.codexCredential.cliPath":
		stringValue(&resolved.plan.authority.codexCredential.cliPath)
	case "resolvedExecution.plan.authority.codexCredential.credentialSource":
		stringValue(&resolved.plan.authority.codexCredential.credentialSource)
	case "resolvedExecution.plan.authority.codexCredential.vaultSecretPath":
		stringValue(&resolved.plan.authority.codexCredential.vaultSecretPath)
	case "resolvedExecution.plan.authority.codexCredential.vaultSecretField":
		stringValue(&resolved.plan.authority.codexCredential.vaultSecretField)
	case "resolvedExecution.plan.authority.workloadVault.mode":
		stringValue(&resolved.plan.authority.workloadVault.mode)
	case "resolvedExecution.plan.authority.workloadVault.address":
		stringValue(&resolved.plan.authority.workloadVault.address)
	case "resolvedExecution.plan.authority.workloadVault.authMount":
		stringValue(&resolved.plan.authority.workloadVault.authMount)
	case "resolvedExecution.plan.authority.workloadVault.authRole":
		stringValue(&resolved.plan.authority.workloadVault.authRole)
	case "resolvedExecution.plan.authority.workloadVault.jwtAudience":
		stringValue(&resolved.plan.authority.workloadVault.jwtAudience)
	case "resolvedExecution.plan.authority.workloadZoneVaultConfigDigest":
		stringValue(&resolved.plan.authority.workloadZoneVaultConfigDigest)
	case "resolvedExecution.plan.authority.trustMaterial.vaultCACert":
		boolValue(&resolved.plan.authority.trustMaterial.vaultCACert)
	case "resolvedExecution.plan.authority.trustMaterial.workloadTLSBundle":
		boolValue(&resolved.plan.authority.trustMaterial.workloadTLSBundle)
	case "resolvedExecution.plan.runtimeSupportDigest":
		stringValue(&resolved.plan.runtimeSupportDigest)
	case "resolvedExecution.plan.runtimeIdentityTmpfsSize":
		int64Value(&resolved.plan.runtimeIdentityTmpfsSize)
	case "resolvedExecution.plan.jobEnvelope.jobType":
		stringValue(&resolved.plan.jobEnvelope.jobType)
	case "resolvedExecution.plan.jobEnvelope.groupName":
		stringValue(&resolved.plan.jobEnvelope.groupName)
	case "resolvedExecution.plan.jobEnvelope.groupCount":
		intValue(&resolved.plan.jobEnvelope.groupCount)
	case "resolvedExecution.plan.jobEnvelope.taskName":
		stringValue(&resolved.plan.jobEnvelope.taskName)
	case "resolvedExecution.plan.jobEnvelope.driver":
		stringValue(&resolved.plan.jobEnvelope.driver)
	case "resolvedExecution.plan.jobEnvelope.user":
		stringValue(&resolved.plan.jobEnvelope.user)
	case "resolvedExecution.plan.jobEnvelope.privileged":
		boolValue(&resolved.plan.jobEnvelope.privileged)
	case "resolvedExecution.plan.jobEnvelope.securityOptions":
		stringsValue(&resolved.plan.jobEnvelope.securityOptions)
	case "resolvedExecution.plan.jobEnvelope.restartPolicy.attempts":
		intValue(&resolved.plan.jobEnvelope.restartPolicy.attempts)
	case "resolvedExecution.plan.jobEnvelope.restartPolicy.mode":
		stringValue(&resolved.plan.jobEnvelope.restartPolicy.mode)
	case "resolvedExecution.plan.jobEnvelope.restartPolicy.interval":
		int64Value(&resolved.plan.jobEnvelope.restartPolicy.interval)
	case "resolvedExecution.plan.jobEnvelope.restartPolicy.delay":
		int64Value(&resolved.plan.jobEnvelope.restartPolicy.delay)
	case "resolvedExecution.plan.jobEnvelope.reschedulePolicy.attempts":
		intValue(&resolved.plan.jobEnvelope.reschedulePolicy.attempts)
	case "resolvedExecution.plan.jobEnvelope.reschedulePolicy.unlimited":
		boolValue(&resolved.plan.jobEnvelope.reschedulePolicy.unlimited)
	case "resolvedExecution.plan.jobEnvelope.reschedulePolicy.delay":
		int64Value(&resolved.plan.jobEnvelope.reschedulePolicy.delay)
	case "resolvedExecution.plan.jobEnvelope.reschedulePolicy.delayFunction":
		stringValue(&resolved.plan.jobEnvelope.reschedulePolicy.delayFunction)
	case "resolvedExecution.plan.jobEnvelope.reschedulePolicy.maxDelay":
		int64Value(&resolved.plan.jobEnvelope.reschedulePolicy.maxDelay)
	case "resolvedExecution.material.payloadBytes":
		bytesValue(&resolved.material.payloadBytes)
	case "resolvedExecution.material.runtimeSupportBytes":
		bytesValue(&resolved.material.runtimeSupportBytes)
	case "resolvedExecution.material.mounts":
		if len(resolved.material.mounts) >= 2 {
			resolved.material.mounts[0], resolved.material.mounts[1] = resolved.material.mounts[1], resolved.material.mounts[0]
		}
	case "resolvedExecution.material.mounts[].compressedBytes":
		bytesValue(&resolved.material.mounts[0].compressedBytes)
	case "resolvedExecution.material.mounts[].entries":
		next := append([]validatedMountEntry(nil), resolved.material.mounts[0].entries...)
		if len(next) > 0 {
			added := next[0]
			added.name = text + "added"
			next = append(next, added)
		}
		resolved.material.mounts[0].entries = next
	case "resolvedExecution.material.mounts[].entries[].name":
		stringValue(&resolved.material.mounts[0].entries[0].name)
	case "resolvedExecution.material.mounts[].entries[].directory":
		boolValue(&resolved.material.mounts[0].entries[0].directory)
	case "resolvedExecution.material.mounts[].entries[].mode":
		mode := uint32(resolved.material.mounts[0].entries[0].mode) + uint32(1+len(content))
		resolved.material.mounts[0].entries[0].mode = os.FileMode(mode)
	case "resolvedExecution.material.mounts[].entries[].contents":
		bytesValue(&resolved.material.mounts[0].entries[0].contents)
	case "resolvedExecution.material.trust.vaultCACertBytes":
		bytesValue(&resolved.material.trust.vaultCACertBytes)
	case "resolvedExecution.material.trust.workloadTLSBundleBytes":
		bytesValue(&resolved.material.trust.workloadTLSBundleBytes)
	default:
		return false
	}
	return true
}

func testStoredFormFuzzBindingSkipPaths() map[string]string {
	skip := map[string]string{}
	skip["resolvedExecution.host"] = "captured placement facts are not PB1 semantic binding; TestReliableSubmitBindingHostAndMutableImageLimits holds this"
	skip["resolvedExecution.custodyPlacement"] = "captured placement facts are not PB1 semantic binding; " +
		"TestReliableSubmitBindingHostAndMutableImageLimits holds this"
	skip["resolvedExecution.provenanceRecord"] = "own comment: separate from the plan, material, host context and PB1 input"
	skip["resolvedExecution.trustSubjects"] = "own comment: separate from the plan, material, host context and PB1 input; " +
		"the stored original holds none"
	skip["resolvedExecution.material.mounts[].countedEntries"] = "counted archive quota is derived from compressedBytes and not encoded; " +
		"a change of it leaves the bytes the same"
	skip["resolvedExecution.plan.jobEnvelope.agentContainer"] = "always empty in a keyed submission: the build of a binding refuses the container settings of an agent; " +
		"TestReliableBindingRefusesTheAgentProfile holds this"
	skip["resolvedExecution.plan.authority.withoutIdentity"] = "always false in a keyed submission: the build of a binding refuses a run without an identity; " +
		"TestReliableBindingRefusesTheAgentProfile holds this"
	skip["reliableBindingFamily.validated"] = "constructor validation guard, not canonical bytes; build refuses when false"
	skip["privateBindingKey.validated"] = "constructor validation guard, not canonical bytes; build refuses when false"
	return skip
}

func testStoredFormFuzzBindingSkipBool() map[string]bool {
	skip := testStoredFormFuzzBindingSkipPaths()
	out := make(map[string]bool, len(skip))
	for path := range skip {
		out[path] = true
	}
	return out
}

func testStoredFormFuzzBindingFamily() reliableBindingFamily {
	return reliableBindingFamily{schemaVersion: reliableSubmitRequestSchema, contract: reliableSubmitContract, validated: true}
}

func testStoredFormFuzzBindingKey() privateBindingKey {
	var key privateBindingKey
	key.id = "fuzz-key"
	copy(key.bytes[:], bytes.Repeat([]byte{0x0b}, 32))
	key.validated = true
	return key
}

func testStoredFormFuzzEncodeBinding(resolved resolvedExecution, family reliableBindingFamily) ([]byte, int64, error) {
	size, err := bindingMeasureCanonical(resolved, family)
	if err != nil {
		return nil, 0, err
	}
	var out bytes.Buffer
	if err := bindingEncodeCanonical(&bindingEncoder{writer: &out}, resolved, family); err != nil {
		return nil, 0, err
	}
	if int64(out.Len()) != size {
		return nil, 0, errors.New("counted canonical length differs from written length")
	}
	return out.Bytes(), size, nil
}

func testStoredFormFuzzBindingSpecPaths() []string {
	skip := testStoredFormFuzzBindingSkipBool()
	paths := testStoredFormFuzzLeafPaths(reflect.TypeOf(resolvedExecution{}), "resolvedExecution", skip)
	paths = append(paths, testStoredFormFuzzLeafPaths(reflect.TypeOf(reliableBindingFamily{}), "reliableBindingFamily", skip)...)
	paths = append(paths, testStoredFormFuzzLeafPaths(reflect.TypeOf(privateBindingKey{}), "privateBindingKey", skip)...)
	sort.Strings(paths)
	return paths
}

func testStoredFormFuzzBindingMutationPaths() []string {
	skip := testStoredFormFuzzBindingSkipBool()
	paths := testStoredFormFuzzLeafPaths(reflect.TypeOf(resolvedExecution{}), "resolvedExecution", skip)
	out := make([]string, 0, len(paths))
	for _, path := range paths {
		if skip[path] {
			continue
		}
		out = append(out, path)
	}
	sort.Strings(out)
	return out
}

func TestStoredReliableSubmitBindingFieldCoverage(t *testing.T) {
	skip := testStoredFormFuzzBindingSkipPaths()
	family := testStoredFormFuzzBindingFamily()
	key := testStoredFormFuzzBindingKey()
	paths := testStoredFormFuzzBindingSpecPaths()
	seen := map[string]bool{}
	handled := map[string]bool{
		"reliableBindingFamily.schemaVersion": true,
		"reliableBindingFamily.contract":      true,
		"privateBindingKey.id":                true,
		"privateBindingKey.bytes":             true,
	}
	for _, path := range testStoredFormFuzzBindingMutationPaths() {
		handled[path] = true
	}
	for _, path := range paths {
		if seen[path] {
			t.Fatalf("duplicate field path %s", path)
		}
		seen[path] = true
		reason, skipped := skip[path]
		if skipped && reason == "" {
			t.Fatalf("skip reason for %s is empty", path)
		}
		if !skipped && !handled[path] {
			t.Fatalf("field path %s is neither skipped nor tested", path)
		}
	}
	for path := range handled {
		if !seen[path] {
			t.Fatalf("handled field path %s is not in the reflected struct", path)
		}
	}
	base := testStoredFormFuzzSyntheticResolved()
	baseline, _, err := testStoredFormFuzzEncodeBinding(base, family)
	if err != nil {
		t.Fatalf("synthetic baseline encode: %v", err)
	}
	unchanged := reliableBindingCloneResolved(base)
	if len(unchanged.material.mounts) == 0 {
		t.Fatal("synthetic fixture has no mount archive")
	}
	unchanged.material.mounts[0].countedEntries += 1 + len("changed")
	unchangedBytes, _, unchangedErr := testStoredFormFuzzEncodeBinding(unchanged, family)
	if unchangedErr != nil {
		t.Fatalf("changing countedEntries refused: %v", unchangedErr)
	}
	if !bytes.Equal(unchangedBytes, baseline) {
		t.Fatal("changing countedEntries changed canonical bytes, though the field is not encoded")
	}
	for _, path := range testStoredFormFuzzBindingMutationPaths() {
		mutated := reliableBindingCloneResolved(base)
		if !testStoredFormFuzzBindingMutate(&mutated, path, []byte("changed")) {
			t.Fatalf("no mutator for counted field %s", path)
		}
		encoded, _, encodeErr := testStoredFormFuzzEncodeBinding(mutated, family)
		if encodeErr != nil {
			t.Fatalf("mutated field %s refused: %v", path, encodeErr)
		}
		if bytes.Equal(encoded, baseline) {
			t.Fatalf("changing field %s did not change canonical bytes", path)
		}
		again, _, againErr := testStoredFormFuzzEncodeBinding(mutated, family)
		if againErr != nil || !bytes.Equal(encoded, again) {
			t.Fatalf("changing field %s gave unstable bytes: %v", path, againErr)
		}
	}
	// Family schema/contract are validated to fixed constants by the builder,
	// but the canonical encoder still writes them; changing either changes bytes.
	for _, field := range []struct {
		name   string
		mutate func(*reliableBindingFamily)
	}{
		{"schemaVersion", func(f *reliableBindingFamily) { f.schemaVersion += "x" }},
		{"contract", func(f *reliableBindingFamily) { f.contract += "x" }},
	} {
		changedFamily := family
		field.mutate(&changedFamily)
		changed, _, changedErr := testStoredFormFuzzEncodeBinding(base, changedFamily)
		if changedErr != nil || bytes.Equal(changed, baseline) {
			t.Fatalf("changing family %s did not change bytes: %v", field.name, changedErr)
		}
	}
	// The validated flags are guards, not encoded fields: build refuses them.
	invalidFamily := family
	invalidFamily.validated = false
	if _, err := buildReliableSubmitAdmissionBinding(base, invalidFamily, key); err == nil {
		t.Fatalf("unvalidated family accepted")
	}
	invalidKey := key
	invalidKey.validated = false
	if _, err := buildReliableSubmitAdmissionBinding(base, family, invalidKey); err == nil {
		t.Fatalf("unvalidated binding key accepted")
	}
	// A key ID and key bytes are authenticated in the header/HMAC output.
	validBase, err := testStoredFormFuzzValidResolved()
	if err != nil {
		t.Fatalf("valid resolved: %v", err)
	}
	assessment, err := buildReliableSubmitAdmissionBinding(validBase, family, key)
	if err != nil {
		t.Fatalf("valid base build: %v", err)
	}
	otherID, err := newPrivateBindingKey("fuzz-kez", bytes.Repeat([]byte{0x0b}, 32))
	if err != nil {
		t.Fatalf("other key ID: %v", err)
	}
	otherSecret, err := newPrivateBindingKey("fuzz-key", bytes.Repeat([]byte{0x0c}, 32))
	if err != nil {
		t.Fatalf("other key bytes: %v", err)
	}
	for _, changedKey := range []privateBindingKey{otherID, otherSecret} {
		changedAssessment, err := buildReliableSubmitAdmissionBinding(validBase, family, changedKey)
		if err != nil {
			t.Fatalf("changed key build: %v", err)
		}
		if assessment.boundPlan.EqualBinding(changedAssessment.boundPlan.Binding()) {
			t.Fatalf("changing key id or bytes retained the same PlanBinding")
		}
	}
	if !key.validated || !family.validated {
		t.Fatalf("synthetic fixture keys are not validated")
	}
}

func TestStoredReliableSubmitBindingCanonicalOrderAndCollections(t *testing.T) {
	family := testStoredFormFuzzBindingFamily()
	base := testStoredFormFuzzSyntheticResolved()
	first, _, err := testStoredFormFuzzEncodeBinding(base, family)
	if err != nil {
		t.Fatalf("baseline encode: %v", err)
	}
	reordered := reliableBindingCloneResolved(base)
	reordered.plan.semanticEnvironment = map[string]string{}
	keys := make([]string, 0, len(base.plan.semanticEnvironment))
	for key := range base.plan.semanticEnvironment {
		keys = append(keys, key)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(keys)))
	for _, key := range keys {
		reordered.plan.semanticEnvironment[key] = base.plan.semanticEnvironment[key]
	}
	second, _, err := testStoredFormFuzzEncodeBinding(reordered, family)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("map insertion order changed canonical bytes: %v", err)
	}
	empty := reliableBindingCloneResolved(base)
	empty.plan.semanticEnvironment = nil
	empty.plan.runtimeCommand.arguments = nil
	empty.plan.jobEnvelope.securityOptions = nil
	empty.plan.mounts = nil
	empty.material.mounts = nil
	emptyBytes, _, err := testStoredFormFuzzEncodeBinding(empty, family)
	if err != nil {
		t.Fatalf("nil collections encode: %v", err)
	}
	concrete := reliableBindingCloneResolved(base)
	concrete.plan.semanticEnvironment = map[string]string{}
	concrete.plan.runtimeCommand.arguments = []string{}
	concrete.plan.jobEnvelope.securityOptions = []string{}
	concrete.plan.mounts = []resolvedMountPlan{}
	concrete.material.mounts = []validatedMountArchive{}
	concreteBytes, _, err := testStoredFormFuzzEncodeBinding(concrete, family)
	if err != nil || !bytes.Equal(emptyBytes, concreteBytes) {
		t.Fatalf("nil and empty collections encoded differently: %v", err)
	}
}

func FuzzReliableSubmitBindingEncoding(f *testing.F) {
	family := testStoredFormFuzzBindingFamily()
	key := testStoredFormFuzzBindingKey()
	validBase, err := testStoredFormFuzzValidResolved()
	if err != nil {
		f.Fatalf("valid resolved fixture: %v", err)
	}
	if _, err := buildReliableSubmitAdmissionBinding(validBase, family, key); err != nil {
		f.Fatalf("valid resolved baseline refused: %v", err)
	}
	synthetic := testStoredFormFuzzSyntheticResolved()
	paths := testStoredFormFuzzBindingMutationPaths()
	acceptedEncode := 0
	acceptedBuild := 0
	ranFirstInputs := 0
	seedCount := 0
	addSeed := func(field byte, content []byte) {
		seedCount++
		f.Add(field, content)
	}
	findIndex := func(path string) byte {
		for index, candidate := range paths {
			if candidate == path {
				return byte(index)
			}
		}
		f.Fatalf("no field path %s", path)
		return 0
	}
	addSeed(findIndex("resolvedExecution.plan.outputID"), []byte("changed-output"))
	addSeed(findIndex("resolvedExecution.plan.resources.cpu"), []byte("1"))
	addSeed(findIndex("resolvedExecution.plan.networkAccess"), []byte{1})
	addSeed(findIndex("resolvedExecution.plan.runtimeIdentityTmpfsSize"), []byte("2"))
	addSeed(findIndex("resolvedExecution.plan.runtimeCommand.arguments"), []byte("extra"))
	addSeed(findIndex("resolvedExecution.plan.semanticEnvironment"), []byte("extra"))
	addSeed(findIndex("resolvedExecution.plan.requestSchemaVersion"), []byte("v2"))
	addSeed(findIndex("resolvedExecution.plan.runtimeProfile.image"), []byte("other-image"))
	addSeed(findIndex("resolvedExecution.material.payloadBytes"), []byte{0x50, 0x51})
	addSeed(findIndex("resolvedExecution.material.mounts[].entries[].name"), []byte{0xff})
	addSeed(findIndex("resolvedExecution.plan.jobEnvelope.privileged"), []byte{1})
	addSeed(findIndex("resolvedExecution.plan.authority.codexCredential.applicable"), []byte{0})
	addSeed(0, nil)
	addSeed(255, []byte{0xff, 0x00, 0x01})
	f.Cleanup(func() {
		if f.Failed() || testStoredFormFuzzFuzzing() || ranFirstInputs != seedCount {
			return
		}
		f.Logf("first inputs: %d, accepted encode: %d, accepted build: %d", seedCount, acceptedEncode, acceptedBuild)
		if acceptedEncode == 0 {
			f.Errorf("no first input was accepted by the encoder")
		}
		if acceptedBuild == 0 {
			f.Errorf("no first input was accepted by the binding producer")
		}
	})
	f.Fuzz(func(t *testing.T, field byte, content []byte) {
		ranFirstInputs++
		path := paths[int(field)%len(paths)]
		mutated := reliableBindingCloneResolved(synthetic)
		if !testStoredFormFuzzBindingMutate(&mutated, path, content) {
			t.Fatalf("no mutator for field %s", path)
		}
		before := testStoredFormFuzzAllocatedBytes()
		encoded, size, encodeErr := testStoredFormFuzzEncodeBinding(mutated, family)
		if encodeErr == nil {
			acceptedEncode++
			again, againSize, againErr := testStoredFormFuzzEncodeBinding(mutated, family)
			if againErr != nil || againSize != size || !bytes.Equal(again, encoded) {
				t.Fatalf("same request gave different canonical bytes: %v", againErr)
			}
		}
		validMutated := reliableBindingCloneResolved(validBase)
		if !testStoredFormFuzzBindingMutate(&validMutated, path, content) {
			t.Fatalf("no valid-base mutator for field %s", path)
		}
		assessment, buildErr := buildReliableSubmitAdmissionBinding(validMutated, family, key)
		if buildErr == nil {
			acceptedBuild++
			if !assessment.boundPlan.Valid() || assessment.effectReady {
				t.Fatalf("successful build produced an invalid or effect-ready assessment")
			}
			binding := assessment.boundPlan.Binding()
			bound, boundErr := reliablesubmit.NewBoundPlan(binding, assessment.boundPlan.Witness())
			if boundErr != nil || !bound.EqualBinding(binding) {
				t.Fatalf("written PlanBinding was not accepted back: %v", boundErr)
			}
			repeated, repeatErr := buildReliableSubmitAdmissionBinding(validMutated, family, key)
			if repeatErr != nil || !assessment.boundPlan.EqualBinding(repeated.boundPlan.Binding()) {
				t.Fatalf("same request gave a different PlanBinding: %v", repeatErr)
			}
		}
		allocated := testStoredFormFuzzAllocatedBytes() - before
		allowed := uint64(16<<20) + 64*(uint64(len(content))+4096)
		if allocated > allowed {
			t.Fatalf("encoding %d content bytes allocated %d bytes, more than %d", len(content), allocated, allowed)
		}
	})
}

func testStoredFormFuzzRequestKey(seed byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{seed}, reliableSubmitKeyRawLength))
}

func testStoredFormFuzzRequestBody(keyText string, outer map[string]any, invocation map[string]any) ([]byte, error) {
	body := map[string]any{
		"schema_version": reliableSubmitRequestSchema,
		"reliable_submit": map[string]any{
			"contract":   reliableSubmitContract,
			"submit_key": keyText,
		},
		"invocation": invocation,
	}
	for name, value := range outer {
		body[name] = value
	}
	return json.Marshal(body)
}

func testStoredFormFuzzValidRequestBody(keyText string) ([]byte, error) {
	return testStoredFormFuzzRequestBody(keyText, map[string]any{
		"mode": "async", "timeout_seconds": 5, "resources": map[string]any{"cpu": 10, "memory_mb": 128},
	}, map[string]any{
		"schema_version": "v1", "artifact_digest": "sha256:" + strings.Repeat("a", 64),
		"derivation_spec_digest": "sha256:" + strings.Repeat("b", 64), "output_id": "output",
		"argv": []string{"arg-one", "arg-two"}, "env": map[string]string{"ENV_ONE": "value-one"},
		"mounts": []map[string]any{{"source": map[string]any{"artifact_digest": "sha256:" + strings.Repeat("c", 64)},
			"target_path": "/execution/mounts/m", "read_only": true}},
		"annotations": map[string]string{"NOTE": "value"},
	})
}

func TestStoredReliableSubmitContractFieldCoverage(t *testing.T) {
	skip := map[string]bool{}
	paths := testStoredFormFuzzLeafPaths(reflect.TypeOf(validatedReliableSubmitRequest{}),
		"validatedReliableSubmitRequest", skip)
	sort.Strings(paths)
	keyText := testStoredFormFuzzRequestKey(0x41)
	body, err := testStoredFormFuzzValidRequestBody(keyText)
	if err != nil {
		t.Fatalf("valid request body: %v", err)
	}
	base, err := parseValidatedReliableSubmitRequest(body, reliableSubmitTestCallerURI)
	if err != nil {
		t.Fatalf("valid request refused: %v", err)
	}
	const requestFact = "parsed and validated request fact; caller/key claim hashes cover only caller and submit key"
	reasons := map[string]string{
		"validatedReliableSubmitRequest.schemaVersion":                             requestFact,
		"validatedReliableSubmitRequest.contract":                                  requestFact,
		"validatedReliableSubmitRequest.invocation.SchemaVersion":                  requestFact,
		"validatedReliableSubmitRequest.invocation.ArtifactDigest":                 requestFact,
		"validatedReliableSubmitRequest.invocation.DerivationSpecDigest":           requestFact,
		"validatedReliableSubmitRequest.invocation.OutputID":                       requestFact,
		"validatedReliableSubmitRequest.invocation.Argv":                           requestFact,
		"validatedReliableSubmitRequest.invocation.Env":                            requestFact,
		"validatedReliableSubmitRequest.invocation.Mounts":                         requestFact,
		"validatedReliableSubmitRequest.invocation.Mounts[].Source.ArtifactDigest": requestFact,
		"validatedReliableSubmitRequest.invocation.Mounts[].TargetPath":            requestFact,
		"validatedReliableSubmitRequest.invocation.Mounts[].ReadOnly":              requestFact,
		"validatedReliableSubmitRequest.invocation.Annotations":                    requestFact,
		"validatedReliableSubmitRequest.effectiveMode":                             requestFact,
		"validatedReliableSubmitRequest.timeoutSeconds":                            requestFact,
		"validatedReliableSubmitRequest.resources.CPU":                             requestFact,
		"validatedReliableSubmitRequest.resources.MemoryMB":                        requestFact,
		"validatedReliableSubmitRequest.resourcesGiven":                            requestFact,
		"validatedReliableSubmitRequest.claimRefs.callerRef":                       "",
		"validatedReliableSubmitRequest.claimRefs.submitKeyRef":                    "",
		"validatedReliableSubmitRequest.claimRefs.claimID":                         "",
	}
	seen := map[string]bool{}
	for _, path := range paths {
		if seen[path] {
			t.Fatalf("duplicate validated request field path %s", path)
		}
		seen[path] = true
		if _, ok := reasons[path]; !ok {
			t.Fatalf("validatedReliableSubmitRequest gained unclassified field %s", path)
		}
	}
	for path := range reasons {
		if !seen[path] {
			t.Fatalf("classified request field %s is not in the struct", path)
		}
	}
	// Omitted mode and resources default to async and no resource object; the
	// validated shape keeps that distinction.
	sparseKey := testStoredFormFuzzRequestKey(0x43)
	sparseRaw := []byte(`{"schema_version":"` + reliableSubmitRequestSchema +
		`","reliable_submit":{"contract":"` + reliableSubmitContract + `","submit_key":"` + sparseKey +
		`"},"invocation":{"schema_version":"v1","artifact_digest":"a","derivation_spec_digest":"b","output_id":"o"}}`)
	sparse, sparseErr := parseValidatedReliableSubmitRequest(sparseRaw, reliableSubmitTestCallerURI)
	if sparseErr != nil {
		t.Fatalf("sparse request refused: %v", sparseErr)
	}
	if sparse.effectiveMode != ExecutionModeAsync || sparse.timeoutSeconds != 0 || sparse.resourcesGiven ||
		sparse.resources.CPU != 0 || sparse.resources.MemoryMB != 0 {
		t.Fatalf("sparse request defaults changed")
	}
	// Every new refusal row prints the error once and checks its named refusal.
	for _, row := range []struct {
		name   string
		body   []byte
		caller string
		want   error
	}{
		{"schema", []byte(`{"schema_version":"v2","reliable_submit":{"contract":"` + reliableSubmitContract +
			`","submit_key":"` + keyText + `"},"invocation":{}}`), reliableSubmitTestCallerURI, errReliableSubmitInvalidRequest},
		{"contract", []byte(`{"schema_version":"` + reliableSubmitRequestSchema + `","reliable_submit":{"contract":"v2",` +
			`"submit_key":"` + keyText + `"},"invocation":{}}`), reliableSubmitTestCallerURI, errReliableSubmitInvalidRequest},
		{"mode", []byte(`{"schema_version":"` + reliableSubmitRequestSchema + `","reliable_submit":{"contract":"` +
			reliableSubmitContract + `","submit_key":"` + keyText + `"},"invocation":{},"mode":"sync"}`),
			reliableSubmitTestCallerURI, errReliableSubmitInvalidRequest},
		{"timeout", []byte(`{"schema_version":"` + reliableSubmitRequestSchema + `","reliable_submit":{"contract":"` +
			reliableSubmitContract + `","submit_key":"` + keyText + `"},"invocation":{},"timeout_seconds":-1}`),
			reliableSubmitTestCallerURI, errReliableSubmitInvalidRequest},
		{"resources", []byte(`{"schema_version":"` + reliableSubmitRequestSchema + `","reliable_submit":{"contract":"` +
			reliableSubmitContract + `","submit_key":"` + keyText + `"},"invocation":{},"resources":{"cpu":0,"memory_mb":1}}`),
			reliableSubmitTestCallerURI, errReliableSubmitInvalidRequest},
		{"caller", body, "not-a-spiffe-id", errReliableSubmitInvalidCaller},
	} {
		if row.want == nil {
			continue
		}
		_, err := parseValidatedReliableSubmitRequest(row.body, row.caller)
		if err == nil || !errors.Is(err, row.want) {
			t.Fatalf("%s refusal = %v, want %v", row.name, err, row.want)
		}
		t.Logf("refusal %s: %v", row.name, err)
	}
	// Parser preserves every invocation field and validates resources.
	changedInvocation, err := testStoredFormFuzzRequestBody(keyText, map[string]any{
		"mode": "async", "timeout_seconds": 6, "resources": map[string]any{"cpu": 11, "memory_mb": 129},
	}, map[string]any{
		"schema_version": "v2", "artifact_digest": "sha256:" + strings.Repeat("d", 64),
		"derivation_spec_digest": "sha256:" + strings.Repeat("e", 64), "output_id": "other-output",
		"argv": []string{"other"}, "env": map[string]string{"ENV_TWO": "value-two"},
		"mounts": []map[string]any{{"source": map[string]any{"artifact_digest": "sha256:" + strings.Repeat("f", 64)},
			"target_path": "/execution/mounts/other", "read_only": false}},
		"annotations": map[string]string{"NOTE": "other"},
	})
	if err != nil {
		t.Fatalf("changed request body: %v", err)
	}
	changed, err := parseValidatedReliableSubmitRequest(changedInvocation, reliableSubmitTestCallerURI)
	if err != nil {
		t.Fatalf("changed valid request refused: %v", err)
	}
	if reflect.DeepEqual(changed, base) {
		t.Fatalf("changed request fields were not preserved by the parser")
	}
	if changed.invocation.SchemaVersion != "v2" || changed.invocation.ArtifactDigest == base.invocation.ArtifactDigest ||
		changed.invocation.DerivationSpecDigest == base.invocation.DerivationSpecDigest ||
		changed.invocation.OutputID != "other-output" || !reflect.DeepEqual(changed.invocation.Argv, []string{"other"}) ||
		changed.invocation.Env["ENV_TWO"] != "value-two" || len(changed.invocation.Mounts) != 1 ||
		changed.invocation.Mounts[0].Source.ArtifactDigest == base.invocation.Mounts[0].Source.ArtifactDigest ||
		changed.invocation.Mounts[0].TargetPath != "/execution/mounts/other" || changed.invocation.Mounts[0].ReadOnly ||
		changed.invocation.Annotations["NOTE"] != "other" || changed.timeoutSeconds != 6 ||
		changed.resources.CPU != 11 || changed.resources.MemoryMB != 129 || !changed.resourcesGiven {
		t.Fatalf("parser lost one or more request fields")
	}
	// Claim refs are hashes over caller and key only; every field of the ref
	// struct changes non-trivially on the right input, and the same input is
	// deterministic.
	if !base.claimRefs.callerRef.Equal(base.claimRefs.callerRef) ||
		!base.claimRefs.submitKeyRef.Equal(base.claimRefs.submitKeyRef) ||
		!base.claimRefs.claimID.Equal(base.claimRefs.claimID) {
		t.Fatalf("claim references are not reflexive")
	}
	sameAgain, err := parseValidatedReliableSubmitRequest(body, reliableSubmitTestCallerURI)
	if err != nil || !reflect.DeepEqual(sameAgain, base) {
		t.Fatalf("same request gave a different validated value: %v", err)
	}
	otherCallerBody, err := testStoredFormFuzzValidRequestBody(keyText)
	if err != nil {
		t.Fatalf("other caller body: %v", err)
	}
	otherCaller, err := parseValidatedReliableSubmitRequest(otherCallerBody, "spiffe://execution.internal/control-plane/other")
	if err != nil {
		t.Fatalf("other caller refused: %v", err)
	}
	if base.claimRefs.callerRef.Equal(otherCaller.claimRefs.callerRef) ||
		base.claimRefs.submitKeyRef.Equal(otherCaller.claimRefs.submitKeyRef) ||
		base.claimRefs.claimID.Equal(otherCaller.claimRefs.claimID) {
		t.Fatalf("changed caller did not change all caller-scoped hashed references")
	}
	otherKeyBody, err := testStoredFormFuzzValidRequestBody(testStoredFormFuzzRequestKey(0x42))
	if err != nil {
		t.Fatalf("other key body: %v", err)
	}
	otherKey, err := parseValidatedReliableSubmitRequest(otherKeyBody, reliableSubmitTestCallerURI)
	if err != nil {
		t.Fatalf("other key refused: %v", err)
	}
	if !base.claimRefs.callerRef.Equal(otherKey.claimRefs.callerRef) ||
		base.claimRefs.submitKeyRef.Equal(otherKey.claimRefs.submitKeyRef) ||
		base.claimRefs.claimID.Equal(otherKey.claimRefs.claimID) {
		t.Fatalf("changed key did not change submit-key and claim references only")
	}
	// Key encoding: one canonical base64url form, and a second spelling is
	// refused.
	rawKey := bytes.Repeat([]byte{0x51}, reliableSubmitKeyRawLength)
	canonicalKey := base64.RawURLEncoding.EncodeToString(rawKey)
	decoded, err := decodeCanonicalReliableSubmitKey(canonicalKey)
	if err != nil || !bytes.Equal(decoded[:], rawKey) {
		t.Fatalf("canonical key encoding did not round trip: %v", err)
	}
	nonCanonicalKey := canonicalKey[:len(canonicalKey)-1] + "B"
	decodedNonCanonical, nonCanonicalErr := decodeCanonicalReliableSubmitKey(nonCanonicalKey)
	if !errors.Is(nonCanonicalErr, errReliableSubmitInvalidKey) || bytes.Equal(decodedNonCanonical[:], rawKey) {
		t.Fatalf("noncanonical key refusal = %v", nonCanonicalErr)
	}
	paddedKey := base64.URLEncoding.EncodeToString(rawKey)
	if _, err := decodeCanonicalReliableSubmitKey(paddedKey); !errors.Is(err, errReliableSubmitInvalidKey) {
		t.Fatalf("padded key refusal = %v", err)
	}
	if canonicalKey == nonCanonicalKey {
		t.Fatalf("test constructed an identical key spelling")
	}
}

func FuzzReliableSubmitRequestParsing(f *testing.F) {
	keyText := testStoredFormFuzzRequestKey(0x31)
	validBody, err := testStoredFormFuzzValidRequestBody(keyText)
	if err != nil {
		f.Fatalf("valid body fixture: %v", err)
	}
	accepted := 0
	acceptedKeys := 0
	ranFirstInputs := 0
	seedCount := 0
	addSeed := func(payload []byte, caller, key string) {
		seedCount++
		f.Add(payload, caller, key)
	}
	addSeed(validBody, reliableSubmitTestCallerURI, keyText)
	sparseBody, err := testStoredFormFuzzRequestBody(keyText, map[string]any{}, map[string]any{
		"artifact_digest": "sha256:a", "derivation_spec_digest": "sha256:b", "output_id": "o",
	})
	if err != nil {
		f.Fatalf("sparse body fixture: %v", err)
	}
	addSeed(sparseBody, reliableSubmitTestCallerURI, keyText)
	addSeed([]byte{}, reliableSubmitTestCallerURI, keyText)
	addSeed([]byte("null"), reliableSubmitTestCallerURI, keyText)
	addSeed([]byte("{}"), reliableSubmitTestCallerURI, keyText)
	addSeed(validBody, "not-a-spiffe-id", keyText)
	addSeed(validBody, reliableSubmitTestCallerURI, "")
	addSeed(validBody, reliableSubmitTestCallerURI, keyText[:42])
	addSeed(validBody, reliableSubmitTestCallerURI, keyText+"A")
	invocationText := `,"invocation":{"artifact_digest":"a","derivation_spec_digest":"b","output_id":"o"}}`
	markerText := `,"reliable_submit":{"contract":"` + reliableSubmitContract + `","submit_key":"` + keyText + `"}`
	duplicateBody := []byte(`{"schema_version":"x","schema_version":"` + reliableSubmitRequestSchema + `"` + markerText + invocationText)
	caseBody := []byte(`{"Schema_Version":"` + reliableSubmitRequestSchema + `"` + markerText + invocationText)
	invalidUTF8Body := []byte(`{"schema_version":"` + reliableSubmitRequestSchema + `"` + markerText +
		`,"invocation":{"artifact_digest":"a","derivation_spec_digest":"b","output_id":"o` + "\xff" + `"}}`)
	canonicalBody := []byte(`{"schema_version":"` + reliableSubmitRequestSchema + `"` + markerText + invocationText)
	addSeed(duplicateBody, reliableSubmitTestCallerURI, keyText)
	addSeed(caseBody, reliableSubmitTestCallerURI, keyText)
	addSeed(invalidUTF8Body, reliableSubmitTestCallerURI, keyText)
	addSeed(canonicalBody, reliableSubmitTestCallerURI, keyText)
	nonCanonical := keyText[:42] + "B"
	addSeed(validBody, reliableSubmitTestCallerURI, nonCanonical)
	padded := base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0x31}, reliableSubmitKeyRawLength))
	addSeed(validBody, reliableSubmitTestCallerURI, padded)
	addSeed(validBody, reliableSubmitTestCallerURI, keyText)
	f.Cleanup(func() {
		if f.Failed() || testStoredFormFuzzFuzzing() || ranFirstInputs != seedCount {
			return
		}
		f.Logf("first inputs: %d, accepted requests: %d, accepted keys: %d", seedCount, accepted, acceptedKeys)
		if accepted == 0 {
			f.Errorf("no first input request was accepted")
		}
		if acceptedKeys == 0 {
			f.Errorf("no first input key was accepted")
		}
	})
	f.Fuzz(func(t *testing.T, payload []byte, caller, keyText string) {
		ranFirstInputs++
		before := testStoredFormFuzzAllocatedBytes()
		validated, parseErr := parseValidatedReliableSubmitRequest(payload, caller)
		if parseErr == nil {
			accepted++
			if validated.schemaVersion != reliableSubmitRequestSchema || validated.contract != reliableSubmitContract {
				t.Fatalf("accepted validation used another schema or contract")
			}
			again, againErr := parseValidatedReliableSubmitRequest(payload, caller)
			if againErr != nil || !reflect.DeepEqual(validated, again) {
				t.Fatalf("same request gave a different validated value: %v", againErr)
			}
		}
		decoded, keyErr := decodeCanonicalReliableSubmitKey(keyText)
		if keyErr == nil {
			acceptedKeys++
			if len(keyText) != reliableSubmitKeyEncodedLength ||
				base64.RawURLEncoding.EncodeToString(decoded[:]) != keyText {
				t.Fatalf("accepted key is not its one canonical spelling: %q", keyText)
			}
			again, againErr := decodeCanonicalReliableSubmitKey(keyText)
			if againErr != nil || again != decoded {
				t.Fatalf("same key gave a different decoded value: %v", againErr)
			}
			if len(payload) > 0 {
				mutated := []byte(keyText)
				index := int(payload[0]) % len(mutated)
				mutated[index] ^= 1
				changed, changedErr := decodeCanonicalReliableSubmitKey(string(mutated))
				if changedErr == nil && changed == decoded {
					t.Fatalf("changed key bytes decoded to the same value")
				}
			}
		} else if !errors.Is(keyErr, errReliableSubmitInvalidKey) {
			t.Fatalf("key refusal = %v, want %v", keyErr, errReliableSubmitInvalidKey)
		}
		allocated := testStoredFormFuzzAllocatedBytes() - before
		allowed := uint64(8<<20) + 64*(uint64(len(payload))+uint64(len(caller))+uint64(len(keyText)))
		if allocated > allowed {
			t.Fatalf("parsing %d bytes allocated %d bytes, more than %d", len(payload), allocated, allowed)
		}
	})
}
