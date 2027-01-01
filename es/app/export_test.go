package app

import (
	"log"

	"execution-substrate/es/admission"
)

// SetHTTPErrorLog sets the error log of a's HTTP server; it takes effect when
// a starts. Only this package's tests use it.
func SetHTTPErrorLog(a *App, errorLog *log.Logger) { a.httpServer.ErrorLog = errorLog }

// AdmissionService returns what a's routes ask. Only this package's tests use
// it.
func AdmissionService(a *App) *admission.Service { return a.service }

// TrimmedMessage is trimmedMessage: a record past its limit has too many
// entries for a test to store.
var TrimmedMessage = trimmedMessage
