package app

import "log"

// SetHTTPErrorLog sets the error log of a's HTTP server; it takes effect when
// a starts. Only this package's tests use it.
func SetHTTPErrorLog(a *App, errorLog *log.Logger) { a.httpServer.ErrorLog = errorLog }

// TrimmedMessage is trimmedMessage: a record past its limit has too many
// entries for a test to store.
var TrimmedMessage = trimmedMessage
