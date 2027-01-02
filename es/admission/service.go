package admission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	arscontract "execution-substrate/ars/contract"
	egscontract "execution-substrate/egs/contract"
	"execution-substrate/es/admission/internal/admissionstate"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
	"execution-substrate/es/internal/addon"
	"execution-substrate/es/internal/lanestate"
	"execution-substrate/internal/contracts/evidence"
	"execution-substrate/internal/contracts/runtimeconfig"
	"execution-substrate/internal/observability"

	"golang.org/x/text/unicode/norm"
	"golang.org/x/text/unicode/rangetable"
)

const (
	codeInvalidRequest                  = "invalid_request"
	codeArtifactEvidenceNotFound        = "artifact_evidence_not_found"
	codeManifestNotFound                = "manifest_not_found"
	codeArtifactEvidenceInvalid         = "artifact_evidence_invalid"
	codeArtifactEvidenceUnavailable     = "artifact_evidence_unavailable"
	codeProvenanceNotFound              = "provenance_not_found"
	codeDerivationMetadataNotFound      = "derivation_metadata_not_found"
	codeDerivationAttestationNotFound   = "derivation_attestation_not_found"
	codeWorkloadIdentityBindingNotFound = "workload_identity_binding_not_found"
	codeProvenanceInvalid               = "provenance_invalid"
	codeDerivationAttestationInvalid    = "derivation_attestation_invalid"
	codeWorkloadIdentityBindingInvalid  = "workload_identity_binding_invalid"
	codeSignerNotAllowed                = "signer_not_allowed"
	codeSignerRevoked                   = "signer_revoked"
	codeArtifactRevoked                 = "artifact_revoked"
	codeWorkloadZoneVaultUnavailable    = "workload_zone_vault_unavailable"
	codeExecutionRuntimeUnavailable     = "execution_runtime_unavailable"
	codeUnsupportedExecutionMode        = "unsupported_execution_mode"
	codeUnsupportedArtifactType         = "unsupported_artifact_type"
	codeUnsupportedCapabilities         = "unsupported_capabilities"
	codeUnsupportedRuntimeProfile       = "unsupported_runtime_profile"
	codeResourceLimitExceeded           = "resource_limit_exceeded"
	codePayloadUnavailable              = "payload_unavailable"
	codeSubmissionFailed                = "submission_failed"
	codeInvalidRunID                    = "invalid_run_id"
	codeExecutionNotFound               = "execution_not_found"
	codeLogsUnavailable                 = "logs_unavailable"
	codeLogsTooLarge                    = "logs_too_large"
	codeLogsIncomplete                  = "logs_incomplete"
	codeResultUnavailable               = "result_unavailable"
	codeResultNotFound                  = "result_not_found"
	codeResultTooLarge                  = "result_too_large"
	codeResultIncomplete                = "result_incomplete"
	codeResultLost                      = "result_lost"
	codeMountConflict                   = "mount_conflict"
	codeMountArtifactInvalid            = "mount_artifact_invalid"
)

var (
	labeledSHA256DigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// reservedRuntimeEnvKeys, reservedRuntimeEnvPrefixes and
	// reservedRuntimeEnvSuffixes name the environment keys a caller may
	// never set, whatever the artifact declares. They are written in upper
	// case and matched against the
	// caller's key with ASCII letters folded to upper case, so http_proxy is
	// reserved with HTTPS_PROXY. They are a backstop, not the boundary: the
	// boundary is the artifact's signed environment allowlist, which admits
	// no caller key when it is empty (validateInvocationAgainstManifest). No
	// list can name every variable every program reads.
	reservedRuntimeEnvKeys = map[string]struct{}{
		// Keys ES sets or owns for the run's identity, platform and trust.
		"PROJECT_NAME":                {},
		"ENVIRONMENT":                 {},
		"PLATFORM":                    {},
		"GUID":                        {},
		"SERVICE_ID":                  {},
		"SESSION_ID":                  {},
		"PARENT_SESSION_ID":           {},
		"TRACEPARENT":                 {},
		"EXEC_SVID_PATH":              {},
		"VAULT_AGENT_TOKEN_PATH":      {},
		"VAULT_ADDR":                  {},
		"VAULT_CACERT":                {},
		"VAULT_NAMESPACE":             {},
		"SSL_CERT_FILE":               {},
		runtimeIdentityEndpointEnvKey: {},

		// The keys the GNU C library removes before it starts a set-user-ID
		// program (glibc 2.42, sysdeps/generic/unsecvars.h). Its LD_ keys are
		// covered by the LD_ prefix below.
		"GCONV_PATH":             {},
		"GETCONF_DIR":            {},
		"GLIBC_TUNABLES":         {},
		"HOSTALIASES":            {},
		"LOCALDOMAIN":            {},
		"LOCPATH":                {},
		"MALLOC_ARENA_MAX":       {},
		"MALLOC_ARENA_TEST":      {},
		"MALLOC_MMAP_MAX_":       {},
		"MALLOC_MMAP_THRESHOLD_": {},
		"MALLOC_PERTURB_":        {},
		"MALLOC_TOP_PAD_":        {},
		"MALLOC_TRACE":           {},
		"MALLOC_TRIM_THRESHOLD_": {},
		"NIS_PATH":               {},
		"NLSPATH":                {},
		"RESOLV_HOST_CONF":       {},
		"RES_OPTIONS":            {},
		"TMPDIR":                 {},
		"TZDIR":                  {},

		// The keys sudo 1.9.16p2 removes from the environment of every
		// command it runs (plugins/sudoers/env.c, initial_badenv_table, the
		// entries that apply on Linux; its wildcard entries are prefixes
		// below), and the entries sudo's development branch adds to that
		// table after 1.9.16p2: _JAVA_OPTIONS, CLASSPATH, NODE_OPTIONS and
		// NODE_PATH here, PYTHONSTARTUP, GIT_SSH_COMMAND and GIT_CONFIG_*
		// under the PYTHON and GIT_ prefixes below, and GCONV_PATH, which
		// the glibc list above already holds.
		"IFS":               {},
		"CDPATH":            {},
		"PATH_LOCALE":       {},
		"KRB5_KTNAME":       {},
		"TERMINFO":          {},
		"TERMINFO_DIRS":     {},
		"TERMPATH":          {},
		"TERMCAP":           {},
		"ENV":               {},
		"BASH_ENV":          {},
		"PS4":               {},
		"GLOBIGNORE":        {},
		"BASHOPTS":          {},
		"SHELLOPTS":         {},
		"JAVA_TOOL_OPTIONS": {},
		"_JAVA_OPTIONS":     {},
		"CLASSPATH":         {},
		"PERLIO_DEBUG":      {},
		"PERLLIB":           {},
		"PERL5LIB":          {},
		"PERL5OPT":          {},
		"PERL5DB":           {},
		"FPATH":             {},
		"NULLCMD":           {},
		"READNULLCMD":       {},
		"ZDOTDIR":           {},
		"TMPPREFIX":         {},
		"RUBYLIB":           {},
		"RUBYOPT":           {},
		"NODE_OPTIONS":      {},
		"NODE_PATH":         {},

		// Keys that decide which program a name runs and where programs read
		// per-user startup and configuration files (Python's user site
		// directory and its usercustomize module, Git, shells), and the Java
		// launcher's own options key.
		"PATH":             {},
		"HOME":             {},
		"JDK_JAVA_OPTIONS": {},

		// Keys that send the run's traffic through a host of the caller's
		// choosing, exempt hosts from a proxy, change which certificates the
		// run trusts, or write its TLS session keys to a file.
		"HTTP_PROXY":                   {},
		"HTTPS_PROXY":                  {},
		"ALL_PROXY":                    {},
		"FTP_PROXY":                    {},
		"NO_PROXY":                     {},
		"SSL_CERT_DIR":                 {},
		"REQUESTS_CA_BUNDLE":           {},
		"CURL_CA_BUNDLE":               {},
		"NODE_EXTRA_CA_CERTS":          {},
		"NODE_TLS_REJECT_UNAUTHORIZED": {},
		"SSLKEYLOGFILE":                {},

		// Keys of the same kinds that the lists above do not name and that
		// no prefix below covers (red-team report 19 and re-check 23 on PR
		// #74): a switch the repository's own Vault login code reads to skip
		// the TLS check (any key ending in INSECURE_SKIP_VERIFY is also
		// reserved, below); client configuration files; other proxies and
		// trust stores; Node.js keys that load or write files; other Java
		// virtual machines' option keys; Python environments and settings
		// modules; programs that other programs start by name; module paths
		// of R and Tcl; build and archive tool options and helper programs;
		// the Go toolchain keys that choose which toolchain, compiler or helper
		// command runs, including pkg-config and the Fortran compiler, where
		// modules, sources and build results come from or go, or how the
		// toolchain builds and fetches (every such key go help environment
		// lists, Go 1.26.5), and the two that change how ES's own Go supervisor
		// runs in the container; the GNU C compiler's keys that choose the
		// programs it runs, the headers and libraries it builds with, extra
		// options, or a file it writes with text the caller chooses: every such
		// key a GCC program reads that the GCC 14.2.0 manual names in any
		// section (gcc/doc/gcc.texi and the files it includes), not only in its
		// section on environment variables, among them MAKE, the program
		// lto-wrapper runs for a parallel link, CXX_MODULE_MAPPER, whose
		// "|program" form names a program cc1plus starts,
		// MSP430_GCC_INCLUDE_DIR, a header and linker-script directory of the
		// msp430 port, and VSB_DIR, which gcc's VxWorks 7 specs read for header
		// directories and to choose a library (the manual's spec-file example);
		// and LPATH and OBJCPLUS_INCLUDE_PATH, which gcc reads and the manual
		// leaves out; and the directory, domain and language list bash reads the
		// translations of $"..." strings from, which it expands as double-quoted
		// text, so a catalog the caller chooses could run commands in a script
		// that translates its messages. Upstream glibc's gettext skips a
		// LANGUAGE entry that holds a path only in set-user-ID programs
		// (intl/dcigettext.c, 2.39 and 2.42), so LANGUAGE=../x can name a
		// catalog outside the directory; the one Ubuntu build tested ignored
		// such entries, and a backstop does not rest on one build.
		"WORKLOAD_VAULT_INSECURE_SKIP_VERIFY": {},
		"WGETRC":                              {},
		"NETRC":                               {},
		"AWS_CONFIG_FILE":                     {},
		"AWS_SHARED_CREDENTIALS_FILE":         {},
		"AWS_CA_BUNDLE":                       {},
		"KUBECONFIG":                          {},
		"GNUPGHOME":                           {},
		"WS_PROXY":                            {},
		"WSS_PROXY":                           {},
		"RSYNC_PROXY":                         {},
		"SOCKS_PROXY":                         {},
		"NODE_REPL_EXTERNAL_MODULE":           {},
		"NODE_COMPILE_CACHE":                  {},
		"NODE_ICU_DATA":                       {},
		"NODE_V8_COVERAGE":                    {},
		"NODE_REDIRECT_WARNINGS":              {},
		"NODE_REPL_HISTORY":                   {},
		"OPENJ9_JAVA_OPTIONS":                 {},
		"IBM_JAVA_OPTIONS":                    {},
		"VIRTUAL_ENV":                         {},
		"DJANGO_SETTINGS_MODULE":              {},
		"SHELL":                               {},
		"PAGER":                               {},
		"MANPAGER":                            {},
		"EDITOR":                              {},
		"VISUAL":                              {},
		"BROWSER":                             {},
		"SUDO_ASKPASS":                        {},
		"R_PROFILE":                           {},
		"R_PROFILE_USER":                      {},
		"R_ENVIRON":                           {},
		"R_ENVIRON_USER":                      {},
		"R_LIBS":                              {},
		"R_LIBS_USER":                         {},
		"R_LIBS_SITE":                         {},
		"TCLLIBPATH":                          {},
		"MAKEFLAGS":                           {},
		"MFLAGS":                              {},
		"GNUMAKEFLAGS":                        {},
		"MAKEFILES":                           {},
		"TAR_OPTIONS":                         {},
		"LESSOPEN":                            {},
		"LESSCLOSE":                           {},
		"CC":                                  {},
		"CXX":                                 {},
		"CPP":                                 {},
		"LD":                                  {},
		"AR":                                  {},
		"AS":                                  {},
		"CFLAGS":                              {},
		"CXXFLAGS":                            {},
		"CPPFLAGS":                            {},
		"LDFLAGS":                             {},
		"RUSTFLAGS":                           {},
		"RUSTDOC":                             {},
		"RUSTDOCFLAGS":                        {},
		"GODEBUG":                             {},
		"GOTRACEBACK":                         {},
		"GOFLAGS":                             {},
		"GOENV":                               {},
		"GOTOOLCHAIN":                         {},
		"GOPROXY":                             {},
		"GONOPROXY":                           {},
		"GOPRIVATE":                           {},
		"GOINSECURE":                          {},
		"GOSUMDB":                             {},
		"GONOSUMDB":                           {},
		"GONOSUMCHECK":                        {},
		"GOROOT":                              {},
		"GOPATH":                              {},
		"GOBIN":                               {},
		"GOCACHE":                             {},
		"GOCACHEPROG":                         {},
		"GOMODCACHE":                          {},
		"GOWORK":                              {},
		"GOAUTH":                              {},
		"GOVCS":                               {},
		"GOEXPERIMENT":                        {},
		"GOTMPDIR":                            {},
		"GCCGO":                               {},
		"GCCGOTOOLDIR":                        {},
		"FC":                                  {},
		"GCC_EXEC_PREFIX":                     {},
		"COMPILER_PATH":                       {},
		"LIBRARY_PATH":                        {},
		"CPATH":                               {},
		"C_INCLUDE_PATH":                      {},
		"CPLUS_INCLUDE_PATH":                  {},
		"OBJC_INCLUDE_PATH":                   {},
		"GCC_COMPARE_DEBUG":                   {},
		"LPATH":                               {},
		"OBJCPLUS_INCLUDE_PATH":               {},
		"DEPENDENCIES_OUTPUT":                 {},
		"SUNPRO_DEPENDENCIES":                 {},
		"MAKE":                                {},
		"CXX_MODULE_MAPPER":                   {},
		"MSP430_GCC_INCLUDE_DIR":              {},
		"VSB_DIR":                             {},
		"TEXTDOMAINDIR":                       {},
		"TEXTDOMAIN":                          {},
		"LANGUAGE":                            {},
	}
	reservedRuntimeEnvPrefixes = []string{
		"EXEC_",
		"EXEC_WORKLOAD_VAULT_",
		// The dynamic loader's keys (glibc and musl), and sudo 1.9.16p2's
		// wildcard entries LD_*, _RLD* and KRB5_CONFIG*.
		"LD_",
		"_RLD",
		"KRB5_CONFIG",
		// CPython and Git read many keys under these prefixes to load code,
		// run commands or change TLS verification. They cover sudo
		// 1.9.16p2's PYTHONHOME, PYTHONPATH, PYTHONINSPECT and
		// PYTHONUSERBASE, and the later PYTHONSTARTUP, GIT_SSH_COMMAND and
		// GIT_CONFIG_*.
		"PYTHON",
		"GIT_",
		// Bash imports a function from a key of this form. Such a key is not
		// a valid caller key name in any case (it ends in %%).
		"BASH_FUNC_",
		// Whole families whose keys load code, name a program or a
		// configuration file, or change TLS trust, the address a client
		// talks to or its credentials (red-team report 19 on PR #74). A
		// family is reserved as a whole so that the list does not have to
		// keep up with each program's next key:
		// the Vault client, beyond the three keys ES sets;
		"VAULT_",
		// per-user configuration directories, which stand in for HOME;
		"XDG_",
		// OpenSSL's configuration file, modules and engines;
		"OPENSSL_",
		// npm settings, which npm reads in either letter case;
		"NPM_CONFIG_",
		// the scheduler's own task variables;
		"NOMAD_",
		// the Codex CLI and OpenAI clients: the configuration directory, and
		// the address requests and the credential go to;
		"CODEX_",
		"OPENAI_",
		// Python's package installer and test runner;
		"PIP_",
		"PYTEST_",
		// Perl and Ruby, which the sudo list covers only in part, and Ruby's
		// gem and bundler settings;
		"PERL",
		"RUBY",
		"GEM_",
		"BUNDLE_",
		// Java's home and option keys, and the two common Java build tools;
		"JAVA_",
		"MAVEN_",
		"GRADLE_",
		// .NET runtime configuration, startup hooks and profilers;
		"DOTNET_",
		"CORECLR_",
		"COMPLUS_",
		// PHP's configuration file and scan directory, and Lua's start code
		// and module paths;
		"PHP",
		"LUA_",
		// Rust's build tool, toolchain installer and compiler wrappers;
		"CARGO_",
		"RUSTUP_",
		"RUSTC",
		// cgo's compiler and linker flags and their allow and deny lists, and
		// the pkg-config program a cgo build runs and the keys that choose
		// the .pc files that give it flags and libraries;
		"CGO_",
		"PKG_CONFIG",
		// client configuration that names helper programs, sockets or
		// trust: Docker, ssh, gRPC and curl.
		"DOCKER_",
		"SSH_",
		"GRPC_",
		"CURL_",
	}
	reservedRuntimeEnvSuffixes = []string{
		// Switches that turn off a client's TLS certificate check, named
		// after the InsecureSkipVerify field of Go's crypto/tls. The
		// repository's own Vault login code reads
		// WORKLOAD_VAULT_INSECURE_SKIP_VERIFY and the legacy reference
		// workload reads REFERENCE_VAULT_INSECURE_SKIP_VERIFY. A suffix, not
		// a list, so that the next workload's switch of the same name is
		// reserved too.
		"INSECURE_SKIP_VERIFY",
	}
)

type Error struct {
	Status  int
	Code    string
	Message string
	// record is Message without the text it quotes from the request. It goes
	// into the record of admission decisions in place of Message: that record
	// holds no free text of a caller. quotingRequestError alone sets it.
	record string
}

// quotingRequestError is a 400 whose message has quoted, a text of the request,
// between before and after. Every message that holds such a text is made here.
func quotingRequestError(code, before, quoted, after string) *Error {
	return &Error{Status: http.StatusBadRequest, Code: code, Message: before + quoted + after, record: before + after}
}

func (e *Error) Error() string {
	return e.Message
}

func (e *Error) recordedMessage() string {
	if e.record != "" {
		return e.record
	}
	return e.Message
}

type Service struct {
	cfg        esconfig.Config
	resultAuth *retainedResultAuthenticator

	workloadZoneVaultConfigRef runtimeconfig.WorkloadZoneVaultConfigRef
	arsClient                  *dependencyClient
	egsClient                  *dependencyClient
	addonClients               map[string]*addon.Client
	// egressLanes are the owner's lanes by name, and laneState asks the host
	// whether one is in place.
	egressLanes map[string]esconfig.EgressLane
	laneState   laneState

	trustModelVerifier       *ed25519Verifier
	provenanceVerifier       *ed25519Verifier
	nomadClient              *nomadClient
	lookups                  *runLookups
	admissionPolicyEvaluator AdmissionPolicyEvaluator
	// operationalRelease names this ES build in the admission digest
	// (operationalReleaseOf): its build information and the SHA-256 of its
	// executable. NewService sets it once, at start-up. Empty means the build
	// has no release, and its admission content has no digest.
	operationalRelease string

	// trustFloor is the port to the trust floor in the installation
	// database (es/controlstate). NewService opens it and sets it once. A
	// Service made without NewService, as tests make them, has none and
	// keeps its floor in memory only.
	trustFloor controlstate.Store
	// decisions is the port to the record of admission decisions in the same
	// database, and decisionConfig and decisionRelease name the es.json and
	// the build in each entry (decision_record.go). NewService sets them once.
	// A Service made without NewService has no record and records nothing.
	decisions       controlstate.DecisionRecord
	decisionConfig  *controlstate.DecisionConfig
	decisionRelease *controlstate.DecisionRelease
	// runs is the port to the run records in the same database. NewService sets
	// it once. It is nil in a Service made without NewService.
	runs controlstate.RunRecords
	// handoffs stores there how the handoff of a run went.
	handoffs runHandoffs

	mu sync.RWMutex
	// trustModel and trustModelSequence are the trust lists and the sequence
	// of the newest trust model an admission, Initialize or GET /health
	// accepted (acceptTrustModel); the keyed handoff's admission content is
	// made from the lists. The floor below can be higher: the keyed handoff's
	// own reads raise it without replacing these lists.
	trustModel         *egscontract.RuntimeTrustPolicy
	trustModelSequence int64
	// trustSequence, trustLists and trustListsKnown are the trust floor as
	// this Service last read or stored it (holdTrustFloor): the highest
	// sequence any of its trust reads accepted, and the SHA-256 of the
	// canonical bytes of the lists that came with it. After a restore the
	// stored floor names no lists, and only a higher sequence is accepted.
	// trustFloorRevision is the stored floor's revision, which the next raise
	// compares; trustFloorStale says that a raise failed or its commit is
	// unknown, or that the start's confirm failed, so the stored floor is
	// read again before the next answer is judged. trustFloorUnconfirmed says that no write of the floor has
	// committed in this process since it read the floor at start
	// (confirmTrustFloor) or since a raise's commit was unknown, so the floor
	// may not be on disk: no answer under its own sequence is accepted.
	trustSequence         int64
	trustLists            [32]byte
	trustListsKnown       bool
	trustFloorRevision    int64
	trustFloorStale       bool
	trustFloorUnconfirmed bool
	// Private operational authority is commissioned only by the unwired handoff.
	// trustModelVerified and trustModelOwner say that this Service loaded and
	// verified its trust model itself; Service.mu protects them.
	trustModelVerified bool
	trustModelOwner    *Service
	// operational is the handle of the admission state: the installed view,
	// the withdrawal and supersession latches and the confirmation time. The
	// state lives in the package admissionstate behind its own lock, and
	// NewService sets the handle once. A Service made without NewService holds
	// the zero handle, which is closed.
	operational      admissionstate.State
	operationalProof *operationalAdmissionProofHooks
}

type dependencyClient struct {
	dependencyName string
	baseURL        *url.URL
	client         *http.Client
}

type ed25519Verifier struct {
	algorithm string
	keyID     string
	publicKey ed25519.PublicKey
}

// TODO: ARS publishes richer health payloads today, but ES must not grow an
//
//	implicit shared health-schema dependency around those additional fields.
//	Revisit only if the platform adopts an explicit shared readiness contract.
//
// healthResponse is intentionally minimal. ES only depends on dependency
type healthResponse struct {
	Status string `json:"status"`
	Ready  bool   `json:"ready"`
}

// signedNoncedTrustModelResponse is EGS's answer on its v2 trust model route
// (.docs/system_overview/contracts.md, section 8).
type signedNoncedTrustModelResponse struct {
	TrustModel egscontract.NoncedTrustModel `json:"trust_model"`
	Algorithm  string                       `json:"algorithm"`
	KeyID      string                       `json:"key_id"`
	Signature  string                       `json:"signature"`
}

type artifactRegistryErrorResponse struct {
	Error string `json:"error"`
}

type discoveredArtifact struct {
	discovery arscontract.ArtifactDiscovery
	evidence  evidence.ArtifactEvidence
}

type preparedArtifact struct {
	privateExecutionValue
	manifest       Manifest
	payloadDigest  string
	targetPlatform string
	networkAccess  bool
	// Two of the five facts a workload grant rule matches on, as signed.
	grantFacts workloadGrantEvidenceFacts
	// Owned full signed record from the same successful artifact admission.
	provenanceRecord string
	// What enforceTrustModel judged this artifact by: Submit judges it again
	// under a second trust read right before it registers the job.
	trustSubject admittedTrustSubject
}

type preparedAdmission struct {
	privateExecutionValue
	admittedRequest             PrepareRequest
	result                      PrepareResult
	artifact                    preparedArtifact
	lane                        resolvedLane
	workloadVaultPlan           esconfig.ResolvedWorkloadVaultAuthPlan
	workloadZoneVaultConfigRef  runtimeconfig.WorkloadZoneVaultConfigRef
	trustModel                  egscontract.RuntimeTrustPolicy
	policyPayloadBytes          []byte
	policyPayloadBytesAvailable bool
}

type admissionIntent uint8

const (
	admissionIntentPrepare admissionIntent = iota
	admissionIntentSubmit
)

func NewService(cfg esconfig.Config) (*Service, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	addonClients := make(map[string]*addon.Client, len(cfg.Addons))
	for _, addonSettings := range cfg.Addons {
		client, err := addon.New(addonSettings)
		if err != nil {
			return nil, fmt.Errorf("build add-on client %q: %w", addonSettings.Name, err)
		}
		addonClients[addonSettings.Name] = client
	}
	egressLanes, err := cfg.EgressLanes()
	if err != nil {
		return nil, err
	}

	workloadZoneVaultConfigRef := cfg.RuntimeConfig.WorkloadZoneVaultConfigRef.Normalized()
	arsClient, err := newDependencyClient(cfg.Dependencies.ArtifactRegistry, "artifact-registry")
	if err != nil {
		return nil, fmt.Errorf("build artifact registry client: %w", err)
	}
	egsClient, err := newDependencyClient(cfg.Dependencies.ExecutionGovernance, "execution-governance")
	if err != nil {
		return nil, fmt.Errorf("build execution governance client: %w", err)
	}

	trustModelVerifier, err := newEd25519Verifier(cfg.Verification.TrustModel)
	if err != nil {
		return nil, err
	}
	provenanceVerifier, err := newEd25519Verifier(cfg.Verification.Provenance)
	if err != nil {
		return nil, err
	}
	if _, err := newEd25519Verifier(cfg.Verification.DerivationAttestation); err != nil {
		return nil, err
	}
	if _, err := newEd25519Verifier(cfg.Verification.WorkloadIdentityBinding); err != nil {
		return nil, err
	}

	var nomadClient *nomadClient
	var lookups *runLookups
	var resultAuth *retainedResultAuthenticator
	if cfg.SubmitConfigured() {
		resultAuth, err = loadRetainedResultAuthenticator(cfg.Execution)
		if err != nil {
			return nil, err
		}
		// The Nomad token is a startup prerequisite like the result key: a
		// missing or unsafe token file refuses startup before any execution
		// root is provisioned.
		nomadClient, err = newNomadClient(cfg.Nomad)
		if err != nil {
			return nil, fmt.Errorf("build nomad client: %w", err)
		}
		lookups, err = newRunLookups(cfg.Nomad, nomadClient)
		if err != nil {
			return nil, fmt.Errorf("build run lookups: %w", err)
		}
		roots, err := provisionExecutionRoots(cfg.Execution.StagingRootDir, cfg.Execution.ResultsRootDir, nil)
		if err != nil {
			return nil, err
		}
		owner, err := roots.owner()
		if err != nil {
			_ = roots.close()
			return nil, err
		}
		if err := roots.probeCapabilities(owner); err != nil {
			_ = roots.close()
			return nil, fmt.Errorf("validate execution root capabilities: %w", err)
		}
		if err := roots.reobserve(); err != nil {
			_ = roots.close()
			return nil, fmt.Errorf("requalify execution roots after capability probes: %w", err)
		}
		if err := roots.close(); err != nil {
			return nil, fmt.Errorf("close qualified execution roots: %w", err)
		}
		if err := validateExecutionRuntimeInputs(cfg.Execution); err != nil {
			return nil, err
		}
	}

	// The installation database is opened last, so that a refusal above
	// never leaves its lock held.
	trustFloor, floor, err := openTrustFloor(cfg.State)
	if err != nil {
		return nil, err
	}

	service := &Service{
		cfg:                        cfg,
		resultAuth:                 resultAuth,
		workloadZoneVaultConfigRef: workloadZoneVaultConfigRef,
		arsClient:                  arsClient,
		egsClient:                  egsClient,
		addonClients:               addonClients,
		egressLanes:                egressLanes,
		laneState:                  lanestate.New(),
		trustModelVerifier:         trustModelVerifier,
		provenanceVerifier:         provenanceVerifier,
		nomadClient:                nomadClient,
		lookups:                    lookups,
		admissionPolicyEvaluator:   admissionPolicyEvaluatorFromConfig(cfg.AdmissionPolicy),
		operationalRelease:         operationalReleaseOf(debug.ReadBuildInfo, runningExecutableSHA256),
		trustFloor:                 trustFloor,
		decisions:                  trustFloor,
		runs:                       trustFloor,
		decisionConfig:             decisionConfigOf(cfg),
		// The floor read at start is not trusted at its own sequence until
		// confirmTrustFloor has written it again.
		trustFloorUnconfirmed: true,
	}
	service.decisionRelease = decisionReleaseOf(service.operationalRelease)
	service.setTrustFloor(floor)
	service.confirmTrustFloor(context.Background())
	service.operational = admissionstate.New(service)
	return service, nil
}

// Close releases the installation database. The Service refuses every
// admission afterwards: its next trust read reads the floor again, which a
// closed database refuses.
func (s *Service) Close() error {
	if s == nil || s.trustFloor == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trustFloorStale = true
	return s.trustFloor.Close()
}

func validateExecutionRuntimeInputs(cfg esconfig.ExecutionConfig) error {
	if err := validateSPIREWorkloadAPISocketPathConfigShape(cfg.SPIREWorkloadAPISocketPath); err != nil {
		return err
	}
	if err := validateBoundedRegularFile(cfg.RuntimeSupportBinary, maxRuntimeSupportBytes); err != nil {
		return fmt.Errorf("validate execution.runtime_support_binary: %w", err)
	}
	return nil
}

func validateSPIREWorkloadAPISocketPathConfigShape(path string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return fmt.Errorf("validate execution.spire_workload_api_socket_path: path is required")
	}
	if !filepath.IsAbs(trimmed) {
		return fmt.Errorf("validate execution.spire_workload_api_socket_path: path must be absolute")
	}
	return nil
}

// Initialize accepts the first trust model before ES serves: ES does not start
// without a trust model it can verify.
func (s *Service) Initialize(ctx context.Context) error {
	if s.operational.Commissioned() {
		return fmt.Errorf("private operational authority is already commissioned or withdrawn")
	}
	served, sequence, err := s.fetchVerifiedNoncedTrustModel(ctx)
	if err != nil {
		return err
	}

	// Service.mu is held across this question and the write below. An install
	// holds it too, so no view is installed between the two.
	s.mu.Lock()
	if s.operational.Commissioned() {
		s.mu.Unlock()
		return fmt.Errorf("private operational authority was commissioned during trust load")
	}
	// An answer under a sequence lower than the stored floor, or under the
	// floor's sequence with other lists, is refused here, and ES does not
	// start.
	if err := s.acceptTrustModel(ctx, served, sequence); err != nil {
		s.mu.Unlock()
		return err
	}
	s.trustModelVerified = true
	s.trustModelOwner = s
	s.mu.Unlock()

	return nil
}

// fetchVerifiedNoncedTrustModel asks EGS for the v2 trust model with a nonce
// drawn for this request alone, and returns its normalized trust lists and
// their sequence. It refuses an answer that is not strictly the v2 shape,
// that answers another nonce, whose sequence or lists are outside their
// rules, or whose signature does not verify under verification.trust_model.
// It reads and changes no Service state but the dependency and the key, and
// it holds no lock. currentTrustModel, Initialize, commission, advance and
// the confirmation are its callers.
func (s *Service) fetchVerifiedNoncedTrustModel(ctx context.Context) (_ egscontract.RuntimeTrustPolicy, _ int64, err error) {
	// ES logs the reason why it has no trust model. Until the signature has
	// verified, that reason can quote whoever answers at EGS's address: a name
	// in a certificate, or any part of the answer.
	defer func() {
		if err != nil {
			err = observability.LogTextError(err)
		}
	}()
	if s.egsClient == nil || s.egsClient.client == nil || s.trustModelVerifier == nil {
		return egscontract.RuntimeTrustPolicy{}, 0, errors.New("trust model v2: no EGS client")
	}
	var drawn [egscontract.NoncedTrustModelNonceBytes]byte
	if _, err := rand.Read(drawn[:]); err != nil {
		return egscontract.RuntimeTrustPolicy{}, 0, fmt.Errorf("trust model v2: draw nonce: %w", err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(drawn[:])
	requestCtx, cancel := context.WithTimeout(ctx, s.egsClient.client.Timeout)
	defer cancel()
	response, err := s.egsClient.getWithQuery(requestCtx, egscontract.NoncedTrustModelPath,
		url.Values{egscontract.NoncedTrustModelNonceParameter: {nonce}})
	if err != nil {
		return egscontract.RuntimeTrustPolicy{}, 0, fmt.Errorf("fetch trust model v2: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return egscontract.RuntimeTrustPolicy{}, 0, fmt.Errorf("fetch trust model v2: unexpected status %d", response.StatusCode)
	}
	var payload signedNoncedTrustModelResponse
	if err := decodeBoundedJSONResponse(response, &payload); err != nil {
		return egscontract.RuntimeTrustPolicy{}, 0, fmt.Errorf("decode trust model v2: %w", err)
	}
	if payload.TrustModel.Nonce != nonce {
		return egscontract.RuntimeTrustPolicy{}, 0, errors.New("trust model v2 answers another nonce")
	}
	// SignedBytes validates the format, the nonce's spelling, the sequence's
	// range and the lists before it makes the statement about them.
	signed, err := payload.TrustModel.SignedBytes()
	if err != nil {
		return egscontract.RuntimeTrustPolicy{}, 0, fmt.Errorf("validate trust model v2: %w", err)
	}
	if err := s.trustModelVerifier.verifyDetached(signed, payload.KeyID, payload.Algorithm, payload.Signature); err != nil {
		return egscontract.RuntimeTrustPolicy{}, 0, fmt.Errorf("verify trust model v2: %w", err)
	}
	return payload.TrustModel.RuntimeTrust.Normalized(), payload.TrustModel.Sequence, nil
}

// currentTrustModel returns the trust lists an admission enforces: EGS's
// answer to a request with a nonce of its own, verified and accepted. So a
// change of the lists EGS serves applies to the next admission, without an ES
// restart. It refuses when EGS cannot be asked or its answer does not verify,
// and when acceptTrustModel refuses the answer. It holds no lock while it asks
// EGS. It gives EGS at most four fifths of ES's HTTP write timeout, besides
// the EGS client's own timeout, so that a caller still receives the refusal
// before the write timeout closes its connection when EGS does not answer. A
// write timeout of zero sets no limit, as in net/http.
func (s *Service) currentTrustModel(ctx context.Context) (egscontract.RuntimeTrustPolicy, error) {
	decisionFrom(ctx).askTrust()
	if write := s.cfg.WriteTimeout(); write > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, write-write/5)
		defer cancel()
	}
	served, sequence, err := s.fetchVerifiedNoncedTrustModel(ctx)
	if err != nil {
		return egscontract.RuntimeTrustPolicy{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.acceptTrustModel(ctx, served, sequence); err != nil {
		return egscontract.RuntimeTrustPolicy{}, err
	}
	return snapshotRuntimeTrustModel(served), nil
}

// acceptTrustModel judges a verified answer against the trust floor
// (holdTrustFloor), which stores a higher sequence before anything uses it,
// and then makes its lists the newest ones this Service accepted. The
// caller holds Service.mu.
func (s *Service) acceptTrustModel(ctx context.Context, served egscontract.RuntimeTrustPolicy, sequence int64) error {
	lists, err := trustListsDigest(served)
	if err != nil {
		return fmt.Errorf("EGS served trust lists ES cannot encode: %w", err)
	}
	if err := s.holdTrustFloor(ctx, sequence, lists); err != nil {
		return err
	}
	decisionFrom(ctx).trusted(sequence, lists)
	// The floor passed, so an answer under the sequence of the held lists
	// carries those lists, and the held lists stay as they are.
	if s.trustModel != nil && sequence <= s.trustModelSequence {
		return nil
	}
	accepted := snapshotRuntimeTrustModel(served)
	s.trustModel = &accepted
	s.trustModelSequence = sequence
	return nil
}

// admittedTrustSubject is one artifact an admission judged under the trust
// model, the main artifact or a mount's, by the digest and the evidence seal's
// key ID it gave enforceTrustModel.
type admittedTrustSubject struct {
	privateExecutionValue
	artifactDigest string
	signerKeyID    string
	mount          bool
}

// recheckTrustBeforeRegister reads the trust model a second time, the way
// each admission reads it (currentTrustModel: the same nonce rule, sequence
// rule and wait), and judges every subject of the admission again under that
// answer. Submit calls it after it has staged the run and immediately before
// it registers the job, so a revocation EGS starts serving while the
// admission still fetches artifacts, asks Nomad or stages files stops the run
// before Nomad has it. A refused main artifact keeps its own code; a refused
// mount artifact gets 409 mount_artifact_invalid, as at its first check. An
// unreadable trust model refuses with 503 trust_model_unavailable. The disk
// can hold the read up while it stores a new trust floor: a Submit that has
// ended by then is refused here, because Nomad's client would send nothing and
// ES would answer that the run may have started. Submit always has the main
// artifact as a subject: none at all is a defect and refuses.
func (s *Service) recheckTrustBeforeRegister(ctx context.Context, subjects []admittedTrustSubject) *Error {
	if len(subjects) == 0 || subjects[0].mount {
		return &Error{
			Status:  http.StatusInternalServerError,
			Code:    codeSubmissionFailed,
			Message: "execution submission failed",
		}
	}
	trustModel, trustErr := s.currentTrustModel(ctx)
	if trustErr != nil {
		log.Printf("es admission: trust model unavailable: %v", trustErr)
		return &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    "trust_model_unavailable",
			Message: "trust model is unavailable",
		}
	}
	for _, subject := range subjects {
		err := enforceTrustModel(trustModel, subject.signerKeyID, subject.artifactDigest)
		if err != nil && subject.mount {
			return remapMountArtifactPreparationError(err)
		}
		if err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return requestEndedSubmissionError(ctx, nil)
	}
	return nil
}

// Health asks ARS whether it is ready and asks EGS for the trust model the way
// an admission does, so TrustModelLoaded says whether an admission could get
// a trust model now. It asks the record of admission decisions whether it
// knows a reason to take no entry.
func (s *Service) Health(ctx context.Context) HealthSnapshot {
	type result struct {
		ok bool
	}

	arsCh := make(chan result, 1)

	go func() {
		arsCh <- result{ok: s.arsClient.checkReady(ctx)}
	}()

	_, trustErr := s.currentTrustModel(ctx)
	if trustErr != nil {
		log.Printf("es health: trust model unavailable: %v", trustErr)
	}
	recordErr := s.checkDecisionRecord(ctx)
	if recordErr != nil {
		log.Printf("es health: the record of admission decisions takes no entry: %v", recordErr)
	}
	arsResult := <-arsCh

	return HealthSnapshot{
		ArtifactRegistryHealthy: arsResult.ok,
		TrustModelLoaded:        trustErr == nil,
		DecisionRecordAvailable: recordErr == nil,
	}
}

func (s *Service) Prepare(ctx context.Context, req PrepareRequest) (_ PrepareResult, refusal *Error) {
	ctx, decision := s.beginDecision(ctx, OperationPrepare)
	defer decision.close(ctx, &refusal)
	prepared, err := s.prepareAdmission(ctx, req, admissionIntentPrepare)
	if err != nil {
		return PrepareResult{}, err
	}
	decision.at(stageExecution)
	if err := s.validateRuntimeProfileForPrepare(prepared.admittedRequest, prepared); err != nil {
		return PrepareResult{}, err
	}
	if err := decision.admit(ctx, executionLocator{}); err != nil {
		return PrepareResult{}, err
	}
	return prepared.result, nil
}

func (s *Service) prepareAdmission(ctx context.Context, req PrepareRequest, intent admissionIntent) (preparedAdmission, *Error) {
	req = snapshotAdmissionRequest(req)
	decision := decisionFrom(ctx)
	decision.at(stageRequest)
	switch intent {
	case admissionIntentPrepare:
	case admissionIntentSubmit:
		if req.Mode == "" {
			req.Mode = ExecutionModeAsync
		}
		if req.Mode != ExecutionModeAsync {
			return preparedAdmission{}, &Error{
				Status:  http.StatusBadRequest,
				Code:    codeUnsupportedExecutionMode,
				Message: "only async submission is supported in this execution slice",
			}
		}
	default:
		panic("unknown private admission intent")
	}
	if err := validatePrepareRequest(&req); err != nil {
		return preparedAdmission{}, err
	}
	decision.artifact(req.Invocation.ArtifactDigest)

	trustModel, trustErr := s.currentTrustModel(ctx)
	if trustErr != nil {
		log.Printf("es admission: trust model unavailable: %v", trustErr)
		return preparedAdmission{}, &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    "trust_model_unavailable",
			Message: "trust model is unavailable",
		}
	}

	decision.at(stageArtifact)
	artifact, err := s.prepareArtifact(ctx, req, trustModel)
	if err != nil {
		return preparedAdmission{}, err
	}

	decision.at(stageWorkloadVault)
	workloadVaultRef := s.workloadZoneVaultConfigRef
	workloadVaultConfig, err := s.fetchWorkloadZoneVaultConfig(ctx, workloadVaultRef)
	if err != nil {
		return preparedAdmission{}, err
	}

	plan, resolveErr := s.cfg.WorkloadVaultAuth.Resolve(workloadVaultConfig)
	if resolveErr != nil {
		return preparedAdmission{}, &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    codeWorkloadZoneVaultUnavailable,
			Message: "workload-zone vault configuration is invalid",
		}
	}

	decision.at(stageNetworkGrant)
	granted, grantErr := s.decideWorkloadGrants(ctx, req, artifact)
	if grantErr != nil {
		return preparedAdmission{}, grantErr
	}
	lane, laneErr := s.resolveLane(granted.egressLane, req.Invocation.Env)
	if laneErr != nil {
		return preparedAdmission{}, laneErr
	}

	decision.at(stageContentPolicy)
	policyPayloadBytes, policyPayloadBytesAvailable, policyErr := s.enforceAdmissionPolicy(ctx, req, artifact)
	if policyErr != nil {
		return preparedAdmission{}, policyErr
	}

	return preparedAdmission{
		admittedRequest: snapshotAdmissionRequest(req),
		result: PrepareResult{
			Success: true,
		},
		artifact:                    artifact,
		lane:                        lane,
		workloadVaultPlan:           plan,
		workloadZoneVaultConfigRef:  workloadVaultRef,
		trustModel:                  trustModel,
		policyPayloadBytes:          policyPayloadBytes,
		policyPayloadBytesAvailable: policyPayloadBytesAvailable,
	}, nil
}

func (s *Service) prepareArtifact(ctx context.Context, req PrepareRequest, trustModel egscontract.RuntimeTrustPolicy) (preparedArtifact, *Error) {
	discovery, err := s.fetchArtifactDiscovery(ctx, req.Invocation.ArtifactDigest)
	if err != nil {
		return preparedArtifact{}, err
	}
	artifact, err := s.prepareArtifactFromDiscovery(ctx, req, trustModel, discovery)
	if err != nil {
		return preparedArtifact{}, err
	}
	// The successful ordinary resolution owns the exact typed record it used.
	// This carrier is inert for ordinary Submit and never enters its plan. A
	// record that cannot be represented leaves the carrier empty: ordinary
	// Prepare and Submit proceed, and the private builder refuses an empty one.
	if fullRecord, marshalErr := json.Marshal(discovery.evidence); marshalErr == nil {
		artifact.provenanceRecord = string(fullRecord)
	}
	return artifact, nil
}

func (s *Service) fetchArtifactDiscovery(ctx context.Context, artifactDigest string) (discoveredArtifact, *Error) {
	discovery, err := s.fetchArtifactDiscoveryRecord(ctx, artifactDigest)
	if err != nil {
		return discoveredArtifact{}, err
	}
	artifactEvidence, err := s.fetchArtifactEvidenceBlob(ctx, artifactDigest, discovery.Evidence.Digest)
	if err != nil {
		return discoveredArtifact{}, err
	}
	decisionFrom(ctx).evidenceRead(discovery.Evidence.Digest)
	return discoveredArtifact{
		discovery: discovery,
		evidence:  artifactEvidence,
	}, nil
}

func (s *Service) fetchArtifactDiscoveryRecord(ctx context.Context, artifactDigest string) (arscontract.ArtifactDiscovery, *Error) {
	response, err := s.arsClient.get(ctx, "/v1/artifacts/"+artifactDigest+"/discovery")
	if err != nil {
		return arscontract.ArtifactDiscovery{}, &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    codeArtifactEvidenceUnavailable,
			Message: "artifact discovery read failed",
		}
	}
	defer response.Body.Close()

	switch response.StatusCode {
	case http.StatusOK:
		var payload arscontract.ArtifactDiscovery
		if err := decodeBoundedJSONResponse(response, &payload); err != nil {
			return arscontract.ArtifactDiscovery{}, &Error{
				Status:  http.StatusServiceUnavailable,
				Code:    codeArtifactEvidenceUnavailable,
				Message: "artifact discovery payload was invalid",
			}
		}
		return payload, nil
	case http.StatusNotFound:
		var payload artifactRegistryErrorResponse
		if err := decodeBoundedCompatibleJSONResponse(response, &payload); err == nil {
			switch strings.TrimSpace(payload.Error) {
			case "artifact not found", "artifact data not registered":
				return arscontract.ArtifactDiscovery{}, &Error{
					Status:  http.StatusNotFound,
					Code:    codeArtifactEvidenceNotFound,
					Message: "artifact evidence not found",
				}
			}
		}
		return arscontract.ArtifactDiscovery{}, &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    codeArtifactEvidenceUnavailable,
			Message: "artifact evidence is unavailable",
		}
	default:
		return arscontract.ArtifactDiscovery{}, &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    codeArtifactEvidenceUnavailable,
			Message: "artifact evidence is unavailable",
		}
	}
}

func (s *Service) fetchArtifactEvidenceBlob(ctx context.Context, artifactDigest string, evidenceDigest string) (evidence.ArtifactEvidence, *Error) {
	unavailable := func(message string) *Error {
		return &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    codeArtifactEvidenceUnavailable,
			Message: message,
		}
	}
	evidenceBytes, fetchErr := s.fetchVerifiedARSBlob(ctx, evidenceDigest, arsBlobViewJSON, maxDependencyJSONResponseBytes)
	if fetchErr != nil {
		switch fetchErr.failure {
		case arsBlobRequestFailed:
			return evidence.ArtifactEvidence{}, unavailable("artifact evidence read failed")
		case arsBlobReadFailed:
			return evidence.ArtifactEvidence{}, unavailable("artifact evidence payload was invalid")
		case arsBlobDigestMismatch:
			return evidence.ArtifactEvidence{}, unavailable(artifactEvidenceDigestMismatchMessage)
		default:
			return evidence.ArtifactEvidence{}, unavailable("artifact evidence is unavailable")
		}
	}
	var payload evidence.ArtifactEvidence
	if err := decodeJSON(bytes.NewReader(evidenceBytes), &payload); err != nil {
		return evidence.ArtifactEvidence{}, unavailable("artifact evidence payload was invalid")
	}
	return payload, nil
}

func (s *Service) prepareArtifactFromDiscovery(ctx context.Context, req PrepareRequest, trustModel egscontract.RuntimeTrustPolicy, discovery discoveredArtifact) (preparedArtifact, *Error) {
	discoveryRecord := discovery.discovery
	artifactEvidence := discovery.evidence
	authorization := artifactEvidence.Claims.Admission.Authorization
	if discoveryRecord.Artifact.ArtifactDigest != req.Invocation.ArtifactDigest {
		return preparedArtifact{}, &Error{
			Status:  http.StatusBadRequest,
			Code:    codeInvalidRequest,
			Message: "artifact digest mismatch between request and artifact discovery",
		}
	}
	if artifactEvidence.Claims.Package.Identity.ArtifactDigest != req.Invocation.ArtifactDigest {
		return preparedArtifact{}, &Error{
			Status:  http.StatusBadRequest,
			Code:    codeInvalidRequest,
			Message: "artifact digest mismatch between request and artifact evidence",
		}
	}
	if authorization.Derivation.DerivationSpecDigest != req.Invocation.DerivationSpecDigest {
		return preparedArtifact{}, &Error{
			Status:  http.StatusBadRequest,
			Code:    codeInvalidRequest,
			Message: "derivation_spec_digest does not match artifact evidence",
		}
	}
	if authorization.Derivation.OutputID != req.Invocation.OutputID {
		return preparedArtifact{}, &Error{
			Status:  http.StatusBadRequest,
			Code:    codeInvalidRequest,
			Message: "output_id does not match artifact evidence",
		}
	}
	artifact, err := s.prepareArtifactFromEvidenceRecord(ctx, trustModel, discoveryRecord, artifactEvidence)
	if err != nil {
		return preparedArtifact{}, err
	}
	if err := validateInvocationAgainstManifest(req.Invocation, artifact.manifest); err != nil {
		return preparedArtifact{}, err
	}
	decisionFrom(ctx).mounts(req.Invocation.Mounts)
	return artifact, nil
}

func (s *Service) prepareArtifactFromEvidenceRecord(ctx context.Context, trustModel egscontract.RuntimeTrustPolicy, discovery arscontract.ArtifactDiscovery, artifactEvidence evidence.ArtifactEvidence) (preparedArtifact, *Error) {
	artifactDigest := strings.TrimSpace(discovery.Artifact.ArtifactDigest)
	execution := artifactEvidence.Claims.Admission.Execution
	if artifactEvidence.Claims.Package.Identity.ArtifactDigest != artifactDigest {
		return preparedArtifact{}, &Error{
			Status:  http.StatusForbidden,
			Code:    codeArtifactEvidenceInvalid,
			Message: "artifact evidence does not match the requested artifact digest",
		}
	}
	if err := artifactEvidence.Validate(); err != nil {
		if errors.Is(err, evidence.ErrRetiredClaimsSchema) {
			return preparedArtifact{}, &Error{
				Status:  http.StatusForbidden,
				Code:    codeArtifactEvidenceInvalid,
				Message: "artifact evidence uses retired claims schema v1: publish the artifact again and request it by its new artifact digest",
			}
		}
		return preparedArtifact{}, &Error{
			Status:  http.StatusForbidden,
			Code:    codeArtifactEvidenceInvalid,
			Message: "artifact evidence is structurally invalid",
		}
	}
	if artifactEvidence.Claims.Package.Identity.PayloadDigest != strings.TrimSpace(discovery.Payload.Digest) {
		return preparedArtifact{}, &Error{
			Status:  http.StatusForbidden,
			Code:    codeArtifactEvidenceInvalid,
			Message: "artifact discovery payload reference does not match artifact evidence",
		}
	}
	if artifactEvidence.Claims.Package.Identity.ArtifactType != strings.TrimSpace(discovery.Artifact.ArtifactType) {
		return preparedArtifact{}, &Error{
			Status:  http.StatusForbidden,
			Code:    codeArtifactEvidenceInvalid,
			Message: "artifact discovery artifact type does not match artifact evidence",
		}
	}
	if artifactEvidence.Claims.Package.Identity.IntentDigest != strings.TrimSpace(discovery.Artifact.IntentDigest) {
		return preparedArtifact{}, &Error{
			Status:  http.StatusForbidden,
			Code:    codeArtifactEvidenceInvalid,
			Message: "artifact discovery intent digest does not match artifact evidence",
		}
	}
	if err := evidence.Verify(artifactEvidence, s.provenanceVerifier.keyID, s.provenanceVerifier.algorithm, s.provenanceVerifier.publicKey); err != nil {
		return preparedArtifact{}, &Error{
			Status:  http.StatusForbidden,
			Code:    codeArtifactEvidenceInvalid,
			Message: "artifact evidence signature verification failed",
		}
	}
	grantFacts := workloadGrantEvidenceFactsFrom(artifactEvidence)
	decisionFrom(ctx).evidenceVerified(artifactEvidence.Claims.Package.Identity.ArtifactType, grantFacts, execution.Access.NetworkAccess)
	if err := enforceTrustModel(trustModel, artifactEvidence.Seal.KeyID, artifactDigest); err != nil {
		return preparedArtifact{}, err
	}
	return preparedArtifact{
		manifest:       manifestFromEvidence(artifactEvidence),
		payloadDigest:  strings.TrimSpace(discovery.Payload.Digest),
		targetPlatform: execution.Workload.TargetPlatform,
		networkAccess:  execution.Access.NetworkAccess,
		grantFacts:     grantFacts,
		trustSubject:   admittedTrustSubject{artifactDigest: artifactDigest, signerKeyID: artifactEvidence.Seal.KeyID},
	}, nil
}

func manifestFromEvidence(artifactEvidence evidence.ArtifactEvidence) Manifest {
	runtime := artifactEvidence.Claims.Admission.Execution.Runtime
	return Manifest{
		ArtifactDigest: artifactEvidence.Claims.Package.Identity.ArtifactDigest,
		ArtifactType:   artifactEvidence.Claims.Package.Identity.ArtifactType,
		IntentDigest:   artifactEvidence.Claims.Package.Identity.IntentDigest,
		RuntimeInterface: RuntimeInterface{
			EnvironmentVariables: append([]string(nil), runtime.EnvironmentVariables...),
			RequiredCapabilities: append([]string(nil), runtime.RequiredCapabilities...),
			MountTargets:         append([]string(nil), runtime.MountTargets...),
		},
	}
}

func (s *Service) fetchWorkloadZoneVaultConfig(ctx context.Context, ref runtimeconfig.WorkloadZoneVaultConfigRef) (runtimeconfig.WorkloadZoneVaultConfig, *Error) {
	unavailable := func(message string) *Error {
		return &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    codeWorkloadZoneVaultUnavailable,
			Message: message,
		}
	}
	blobBytes, fetchErr := s.fetchVerifiedARSBlob(ctx, ref.Digest, arsBlobViewJSON, maxDependencyJSONResponseBytes)
	if fetchErr != nil {
		switch fetchErr.failure {
		case arsBlobRequestFailed:
			return runtimeconfig.WorkloadZoneVaultConfig{}, unavailable("artifact registry workload-zone vault blob read failed")
		case arsBlobReadFailed:
			return runtimeconfig.WorkloadZoneVaultConfig{}, unavailable("artifact registry workload-zone vault blob was invalid")
		case arsBlobDigestMismatch:
			return runtimeconfig.WorkloadZoneVaultConfig{}, unavailable(workloadZoneVaultBlobDigestMismatchMessage)
		default:
			return runtimeconfig.WorkloadZoneVaultConfig{}, unavailable("artifact registry workload-zone vault blob is unavailable")
		}
	}

	var payload runtimeconfig.WorkloadZoneVaultConfigBlob
	if err := decodeJSON(bytes.NewReader(blobBytes), &payload); err != nil {
		return runtimeconfig.WorkloadZoneVaultConfig{}, unavailable("artifact registry workload-zone vault blob was invalid")
	}
	if err := payload.Validate(); err != nil {
		return runtimeconfig.WorkloadZoneVaultConfig{}, &Error{
			Status:  http.StatusServiceUnavailable,
			Code:    codeWorkloadZoneVaultUnavailable,
			Message: "artifact registry workload-zone vault blob was invalid",
		}
	}
	return payload.Normalized().VaultConfig, nil
}

func enforceTrustModel(trustModel egscontract.RuntimeTrustPolicy, signerKeyID string, artifactDigest string) *Error {
	for _, allowed := range trustModel.SignerPolicy.AllowedSigners {
		if allowed == signerKeyID {
			goto allowed
		}
	}
	return &Error{
		Status:  http.StatusForbidden,
		Code:    codeSignerNotAllowed,
		Message: "provenance signer is not allowed by the TrustModel",
	}

allowed:
	for _, revoked := range trustModel.SignerPolicy.RevokedSigners {
		if revoked == signerKeyID {
			return &Error{
				Status:  http.StatusForbidden,
				Code:    codeSignerRevoked,
				Message: "provenance signer is revoked by the TrustModel",
			}
		}
	}
	for _, revokedArtifact := range trustModel.ArtifactPolicy.RevokedArtifacts {
		if revokedArtifact == artifactDigest {
			return &Error{
				Status:  http.StatusForbidden,
				Code:    codeArtifactRevoked,
				Message: "artifact is revoked by the TrustModel",
			}
		}
	}
	return nil
}

func validatePrepareRequest(req *PrepareRequest) *Error {
	if req == nil {
		return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "request body is required"}
	}
	if strings.TrimSpace(req.SchemaVersion) == "" {
		req.SchemaVersion = "v1"
	}
	if strings.TrimSpace(req.Invocation.SchemaVersion) == "" {
		req.Invocation.SchemaVersion = "v1"
	}
	if req.Mode != "" && req.Mode != ExecutionModeAsync && req.Mode != ExecutionModeSync {
		return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "mode must be sync or async"}
	}
	if req.TimeoutSeconds < 0 {
		return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "timeout_seconds must be non-negative"}
	}
	if req.TimeoutSeconds > esconfig.MaximumRunLimit {
		return aboveRunLimitError("timeout_seconds")
	}
	if req.Resources != nil {
		if req.Resources.CPU <= 0 {
			return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "resources.cpu must be greater than 0"}
		}
		if req.Resources.MemoryMB < nomadMinimumMemoryMB {
			return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: fmt.Sprintf("resources.memory_mb must be at least %d, the least memory Nomad registers a task with", nomadMinimumMemoryMB)}
		}
		if req.Resources.CPU > esconfig.MaximumRunLimit {
			return aboveRunLimitError("resources.cpu")
		}
		if req.Resources.MemoryMB > esconfig.MaximumRunLimit {
			return aboveRunLimitError("resources.memory_mb")
		}
	}

	invocation := req.Invocation
	if !isLabeledSHA256Digest(invocation.ArtifactDigest) {
		return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "invocation.artifact_digest must be a labeled sha256 digest"}
	}
	if !isLabeledSHA256Digest(invocation.DerivationSpecDigest) {
		return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "invocation.derivation_spec_digest must be a labeled sha256 digest"}
	}
	if strings.TrimSpace(invocation.OutputID) == "" {
		return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "invocation.output_id is required"}
	}
	if len(invocation.OutputID) > maxOutputIDBytes {
		return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: fmt.Sprintf("invocation.output_id is longer than %d bytes: publish the artifact with a shorter output_id", maxOutputIDBytes)}
	}
	return nil
}

func aboveRunLimitError(field string) *Error {
	return &Error{
		Status:  http.StatusBadRequest,
		Code:    codeInvalidRequest,
		Message: fmt.Sprintf("%s must be at most %d", field, esconfig.MaximumRunLimit),
	}
}

// nomadPassesAsWritten reports whether Nomad hands s to the workload exactly
// as written. Nomad's client evaluates "${...}" and "%{...}" in every string of
// a task's driver configuration (the arguments and the mounts) as an HCL
// template, with the node's attributes and metadata, the task's environment
// and a set of functions, and rewrites the escapes "$${" and "%%{". It replaces
// "${name}" in every environment and meta value with a node attribute or an
// environment value. A NUL byte cannot reach a process at all. So a request
// string that ES places in a Nomad job holds none of these, or the workload
// would run with values that ES never admitted, or never start once ES has
// accepted it.
func nomadPassesAsWritten(s string) bool {
	return !strings.Contains(s, "${") && !strings.Contains(s, "%{") && strings.IndexByte(s, 0) < 0
}

const nomadEvaluatedText = `must not contain "${", "%{" or a NUL byte, which Nomad would not pass on as written`

// nomadKeepsDriverString reports whether Nomad's client leaves s, a string of a
// task's driver configuration (an argument or a mount target), unchanged on
// its way to the workload, apart from the templates nomadPassesAsWritten
// refuses. The client parses each such string with HCL, whose template
// scanner drops a byte order mark (U+FEFF) at its start, and holds the result
// as a cty string, which is rewritten to Unicode Normalization Form C. So s
// must not begin with U+FEFF and must be in NFC. ES judges NFC by its own
// tables, of Unicode version norm.Version. A Nomad built with tables of a
// later version could normalize a code point that ES's tables do not know, so
// s also holds only code points assigned in norm.Version. Unicode's
// normalization stability policy then keeps s unchanged by every later
// version. ES writes the job with encoding/json, which writes U+FFFD in place
// of each byte that is not valid UTF-8, so s must also be valid UTF-8. Nomad
// leaves environment keys and values and meta values as they are, so this
// applies to the driver configuration only.
func nomadKeepsDriverString(s string) bool {
	if !utf8.ValidString(s) || strings.HasPrefix(s, "\ufeff") || !norm.NFC.IsNormalString(s) {
		return false
	}
	for _, r := range s {
		if r >= utf8.RuneSelf && (nomadNormalizationAssigned == nil || !unicode.Is(nomadNormalizationAssigned, r)) {
			return false
		}
	}
	return true
}

// nomadNormalizationAssigned holds the code points assigned in the Unicode
// version of ES's normalization tables. If x/text has no table of assigned
// code points for that version it is nil, and nomadKeepsDriverString then
// refuses every string that is not ASCII.
var nomadNormalizationAssigned = rangetable.Assigned(norm.Version)

const nomadRewrittenText = "must be in Unicode Normalization Form C, use only code points assigned in Unicode " + norm.Version + " and not begin with a byte order mark, or Nomad would not pass it on as written"

// nomadMinimumMemoryMB is the least memory Nomad registers a task with
// (Nomad v2.1.1, structs.MinResources and Resources.MeetsMinResources). A
// request below it would be accepted, claimed and staged, and then refused by
// Nomad for good.
const nomadMinimumMemoryMB = 10

// maxProcessStringBytes is the longest single argument, and the longest single
// environment entry (key, equals sign and value), that Linux starts a program
// with: 32 pages of 4 KiB less the closing NUL (MAX_ARG_STRLEN). ES would
// accept, stage and register a run with a longer one, and the run could never
// start.
const maxProcessStringBytes = 131071

// maxOutputIDBytes bounds invocation.output_id. Nomad puts job meta in the
// environment of the run's processes, so without a bound a run whose output ID
// is longer than Linux takes there would be registered and never start.
const maxOutputIDBytes = 256

func validateInvocationAgainstManifest(invocation ArtifactInvocation, manifest Manifest) *Error {
	if manifest.ArtifactDigest != invocation.ArtifactDigest {
		return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "artifact digest mismatch between request and manifest"}
	}
	if len(invocation.Argv) > 100 {
		return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "invocation.argv exceeds the maximum supported count"}
	}
	if !nomadPassesAsWritten(invocation.OutputID) {
		return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "invocation.output_id " + nomadEvaluatedText}
	}
	for _, arg := range invocation.Argv {
		if len(arg) > maxProcessStringBytes {
			return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: fmt.Sprintf("invocation.argv has an argument longer than %d bytes, which Linux cannot start a program with: put the data in a mount", maxProcessStringBytes)}
		}
		if !nomadPassesAsWritten(arg) {
			return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "invocation.argv " + nomadEvaluatedText}
		}
		if !nomadKeepsDriverString(arg) {
			return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "invocation.argv " + nomadRewrittenText}
		}
	}
	// The artifact's signed runtime interface is the only source of what a
	// caller may set or mount. An empty or absent list admits nothing.
	allowedEnv := declaredStringSet(manifest.RuntimeInterface.EnvironmentVariables)
	for _, key := range sortedMapKeys(invocation.Env) {
		value := invocation.Env[key]
		if !nomadPassesAsWritten(key) || !nomadPassesAsWritten(value) {
			return &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "invocation.env " + nomadEvaluatedText}
		}
		if !isPortableEnvironmentKey(key) {
			return quotingRequestError(codeInvalidRequest, "environment key must be ASCII letters, digits and underscores, not starting with a digit", fmt.Sprintf(": %q", key), "")
		}
		if isReservedRuntimeEnvKey(key) {
			return quotingRequestError(codeInvalidRequest, "environment key is reserved for runtime identity or control-plane use", ": "+key, "")
		}
		if _, ok := allowedEnv[key]; !ok {
			return quotingRequestError(codeInvalidRequest, "environment key is not allowed by the runtime interface", ": "+key, "")
		}
		if len(key)+len("=")+len(value) > maxProcessStringBytes {
			return quotingRequestError(codeInvalidRequest, "environment entry", " "+key, fmt.Sprintf(" is longer than %d bytes, which Linux cannot start a program with: put the value in a mount", maxProcessStringBytes))
		}
	}
	if err := validateRuntimeMounts(invocation.Mounts); err != nil {
		return err
	}
	allowedMountTargets := declaredStringSet(manifest.RuntimeInterface.MountTargets)
	for _, mount := range invocation.Mounts {
		if _, ok := allowedMountTargets[mount.TargetPath]; !ok {
			return quotingRequestError(codeInvalidRequest, "mount target_path is not declared by the runtime interface", ": "+mount.TargetPath, "")
		}
	}
	return nil
}

// declaredStringSet returns the trimmed entries of a signed runtime-interface
// list, the form the evidence canonicalization signs.
func declaredStringSet(values []string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[strings.TrimSpace(value)] = struct{}{}
	}
	return set
}

func sortedMapKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// isPortableEnvironmentKey reports whether key is a portable environment
// variable name: an ASCII letter or underscore, then ASCII letters, digits
// and underscores. A key outside that form could carry an equals sign, which
// ends the name in the environment string the container receives, so
// "VAULT_ADDR=x" would set VAULT_ADDR past the reserved-key check.
func isPortableEnvironmentKey(key string) bool {
	if key == "" {
		return false
	}
	for index := 0; index < len(key); index++ {
		c := key[index]
		switch {
		case c == '_', 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z':
		case '0' <= c && c <= '9' && index > 0:
		default:
			return false
		}
	}
	return true
}

func newDependencyClient(cfg esconfig.DependencyConfig, dependencyName string) (*dependencyClient, error) {
	certificate, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load client certificate: %w", err)
	}

	rootPEM, err := os.ReadFile(cfg.RootCAFile)
	if err != nil {
		return nil, fmt.Errorf("read root ca: %w", err)
	}
	rootCAs := x509.NewCertPool()
	if !rootCAs.AppendCertsFromPEM(rootPEM) {
		return nil, fmt.Errorf("append root ca: no valid certificates found")
	}

	baseURL, err := url.Parse(cfg.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse base url: %w", err)
	}

	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      rootCAs,
		ServerName:   cfg.ServerName,
		Certificates: []tls.Certificate{certificate},
	}

	// The client's Timeout does not end a connection that is being made:
	// net/http goes on with it for a later request. These two limits do.
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout: timeout,
		TLSClientConfig:     tlsConfig,
	}

	return &dependencyClient{
		dependencyName: strings.TrimSpace(dependencyName),
		baseURL:        baseURL,
		client: &http.Client{
			Timeout:   timeout,
			Transport: observability.WrapRoundTripper("execution", strings.TrimSpace(dependencyName), true, transport),
			// A redirect is the dependency's answer, never an instruction:
			// following one would let a compromised ARS or EGS make ES send
			// requests to any origin it can reach, including over cleartext.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *dependencyClient) get(ctx context.Context, endpoint string) (*http.Response, error) {
	return c.getWithQuery(ctx, endpoint, nil)
}

// getWithQuery is get with a query string. The values are encoded by
// url.Values, so no value can add a parameter or change the path.
func (c *dependencyClient) getWithQuery(ctx context.Context, endpoint string, query url.Values) (*http.Response, error) {
	requestURL := c.baseURL.ResolveReference(&url.URL{Path: path.Clean(endpoint), RawQuery: query.Encode()})
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return nil, err
	}
	return c.client.Do(request)
}

func (c *dependencyClient) checkReady(ctx context.Context) bool {
	requestCtx, cancel := context.WithTimeout(ctx, c.client.Timeout)
	defer cancel()

	response, err := c.get(requestCtx, "/health")
	if err != nil {
		return false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return false
	}

	var payload healthResponse
	// Dependency health payloads have historically been extension-tolerant.
	// Bound their acquisition without silently converting that compatibility
	// behavior into the strict decoding used by admission-owned contracts.
	if err := decodeBoundedCompatibleJSONResponse(response, &payload); err != nil {
		return false
	}
	return payload.Status == "healthy" && payload.Ready
}

func newEd25519Verifier(cfg esconfig.SignerVerifierConfig) (*ed25519Verifier, error) {
	keyID, publicKey, err := cfg.Ed25519Key()
	if err != nil {
		return nil, err
	}
	return &ed25519Verifier{
		algorithm: "ed25519",
		keyID:     keyID,
		publicKey: publicKey,
	}, nil
}

func (v *ed25519Verifier) verifyDetached(message []byte, keyID string, algorithm string, signatureB64 string) error {
	if strings.TrimSpace(keyID) != v.keyID {
		return fmt.Errorf("unexpected signing key id")
	}
	if strings.TrimSpace(algorithm) != v.algorithm {
		return fmt.Errorf("unexpected signing algorithm")
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signatureB64))
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	if !ed25519.Verify(v.publicKey, message, signature) {
		return fmt.Errorf("signature verification failed")
	}
	return nil
}

func decodeJSON(reader io.Reader, target any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("trailing data after first JSON document")
	}
	return nil
}

func decodeBoundedJSONResponse(response *http.Response, target any) error {
	payload, err := readBoundedResponseBody(response, maxDependencyJSONResponseBytes)
	if err != nil {
		return err
	}
	return decodeJSON(bytes.NewReader(payload), target)
}

func decodeBoundedCompatibleJSONResponse(response *http.Response, target any) error {
	payload, err := readBoundedResponseBody(response, maxDependencyJSONResponseBytes)
	if err != nil {
		return err
	}
	return json.NewDecoder(bytes.NewReader(payload)).Decode(target)
}

func decodeCompatibleJSONDocument(reader io.Reader, target any) error {
	decoder := json.NewDecoder(reader)
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("trailing data after first JSON document")
	}
	return nil
}

func decodeBoundedCompatibleJSONDocumentResponse(response *http.Response, target any) error {
	payload, err := readBoundedResponseBody(response, maxDependencyJSONResponseBytes)
	if err != nil {
		return err
	}
	return decodeCompatibleJSONDocument(bytes.NewReader(payload), target)
}

func digestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func isLabeledSHA256Digest(value string) bool {
	return labeledSHA256DigestPattern.MatchString(value)
}

func isReservedRuntimeEnvKey(key string) bool {
	normalized := asciiUpper(strings.TrimSpace(key))
	if normalized == "" {
		return false
	}
	if _, ok := reservedRuntimeEnvKeys[normalized]; ok {
		return true
	}
	for _, prefix := range reservedRuntimeEnvPrefixes {
		if strings.HasPrefix(normalized, prefix) {
			return true
		}
	}
	for _, suffix := range reservedRuntimeEnvSuffixes {
		if strings.HasSuffix(normalized, suffix) {
			return true
		}
	}
	return false
}

// asciiUpper folds only the ASCII letters a to z. Unicode case mapping would
// fold look-alike letters such as U+017F into ASCII ones, and no program reads
// a variable through such a fold.
func asciiUpper(value string) string {
	folded := []byte(value)
	for index, c := range folded {
		if 'a' <= c && c <= 'z' {
			folded[index] = c - ('a' - 'A')
		}
	}
	return string(folded)
}
