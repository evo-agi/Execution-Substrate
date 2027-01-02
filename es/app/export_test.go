package app

import (
	"context"
	"io"
	"log"

	"execution-substrate/es/controlstate"
)

// SetHTTPErrorLog sets the error log of a's HTTP server; it takes effect when
// a starts. Only this package's tests use it.
func SetHTTPErrorLog(a *App, errorLog *log.Logger) { a.httpServer.ErrorLog = errorLog }

// InstallPolicyInto does the work of `es policy install` on database in
// stateDir, with one signature. Only this package's tests use it.
func InstallPolicyInto(database controlstate.Database, stateDir string, document []byte, role, signature string) (string, error) {
	line, _, err := installPolicy(context.Background(), database, stateDir, document, []signatureFile{{role: role, path: signature}}, nil)
	return line, err
}

// ShowPolicyOf does the work of `es policy show` on database in stateDir. Only
// this package's tests use it.
func ShowPolicyOf(database controlstate.Database, stateDir string, wanted int64, stdout, stderr io.Writer) error {
	return showPolicy(context.Background(), database, stateDir, wanted, stdout, stderr)
}

// TrimmedMessage is trimmedMessage: a record past its limit has too many
// entries for a test to store.
var TrimmedMessage = trimmedMessage

// TrimRecord is trimRecord: a test gives it a database whose trim fails.
var TrimRecord = trimRecord
