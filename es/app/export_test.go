package app

import (
	"context"
	"log"

	"execution-substrate/es/controlstate"
)

// SetHTTPErrorLog sets the error log of a's HTTP server; it takes effect when
// a starts. Only this package's tests use it.
func SetHTTPErrorLog(a *App, errorLog *log.Logger) { a.httpServer.ErrorLog = errorLog }

// InstallPolicyInto does the work of `es policy install` on database, with one
// signature. Only this package's tests use it.
func InstallPolicyInto(database controlstate.Database, document []byte, role, signature string) (string, error) {
	line, _, err := installPolicy(context.Background(), database, document, []signatureFile{{role: role, path: signature}}, nil)
	return line, err
}
