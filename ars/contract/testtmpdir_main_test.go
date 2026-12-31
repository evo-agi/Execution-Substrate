package contract

import (
	"os"
	"testing"

	"execution-substrate/internal/testtmpdir"
)

func TestMain(m *testing.M) { os.Exit(testtmpdir.Main(m)) }
