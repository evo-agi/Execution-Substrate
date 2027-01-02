package app_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	esapp "execution-substrate/es/app"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
)

// movingContext changes the folder of the installation database when the code asks
// it for the nth time whether it has ended.
type movingContext struct {
	context.Context
	left *int
	move func()
}

func (c movingContext) asked() {
	if *c.left--; *c.left == 0 {
		c.move()
	}
}

func (c movingContext) Done() <-chan struct{} {
	c.asked()
	return c.Context.Done()
}

func (c movingContext) Err() error {
	c.asked()
	return c.Context.Err()
}

var ownName = regexp.MustCompile(`\.init-[0-9a-f]{32}`)

// A command whose database is moved away or overwritten meanwhile never says that
// it is done. It says whether the write was stored, and what to do next.
func TestAStateCommandSaysWhenItsDatabaseWasReplaced(t *testing.T) {
	makeDatabase := func(trustFloor int64) []byte {
		dir := filepath.Join(t.TempDir(), "es-state")
		StartRulesMkdir(t, dir, 0o700)
		if _, _, err := controlstate.Init(context.Background(), dir, trustFloor); err != nil {
			t.Fatal(err)
		}
		database, err := os.ReadFile(filepath.Join(dir, controlstate.FileName))
		if err != nil {
			t.Fatal(err)
		}
		return database
	}
	database, older := makeDatabase(5), makeDatabase(4)
	for name, command := range map[string]struct {
		made       bool
		run        func(context.Context, esconfig.Config) (string, error)
		start, end string
	}{
		"init": {false, func(ctx context.Context, cfg esconfig.Config) (string, error) { return esapp.InitState(ctx, cfg, 5) },
			"make the installation database in %s: ", "; find out what changed at that path before you go on"},
		"mark-restored": {true, func(ctx context.Context, cfg esconfig.Config) (string, error) {
			return esapp.MarkStateRestored(ctx, cfg, 9, 0, [32]byte{})
		}, "mark the installation database in %s as restored: ", "; fix this and run es state mark-restored again before you start ES"},
	} {
		for _, way := range []string{"nothing", "a file", "another database", "an older copy"} {
			t.Run(name+", "+way+" in place of the database", func(t *testing.T) {
				t.Parallel()
				stored, notStored, notNamed := 0, 0, 0
				for ask := 1; ; ask++ {
					dir := filepath.Join(t.TempDir(), "es-state")
					StartRulesMkdir(t, dir, 0o700)
					path := filepath.Join(dir, controlstate.FileName)
					if command.made {
						// The older copy is not written at the same moment.
						made := time.Now().Add(-time.Hour)
						if err := errors.Join(os.WriteFile(path, database, 0o600), os.Chtimes(path, made, made)); err != nil {
							t.Fatal(err)
						}
					}
					left := ask
					ctx := movingContext{Context: context.Background(), left: &left, move: func() {
						if way == "an older copy" {
							if err := os.WriteFile(path, older, 0o600); err != nil {
								t.Fatal(err)
							}
							return
						}
						err := os.Rename(dir, dir+"-moved")
						switch way {
						case "a file":
							err = errors.Join(err, os.WriteFile(dir, nil, 0o600))
						case "another database":
							err = errors.Join(err, os.Mkdir(dir, 0o700), os.WriteFile(path, older, 0o600))
						}
						if err != nil {
							t.Fatal(err)
						}
					}}
					line, err := command.run(ctx, esconfig.Config{State: esconfig.StateConfig{Dir: dir}, AdmissionPolicy: nil})
					if left > 0 {
						if err != nil || line == "" {
							t.Fatalf("control: undisturbed: %q, %v", line, err)
						}
						break
					}
					if line != "" || err == nil {
						// The command can also open the copy, or store its write in it.
						if way == "an older copy" && command.made && trustFloorAt(t, dir) == 9 {
							continue
						}
						t.Fatalf("the database was replaced at question %d, and the command says %q, %v", ask, line, err)
					}
					what := "the installation database was replaced or removed while it was open: nothing is at " + path + " now"
					switch way {
					case "a file":
						what = "the installation database could not be read or written: ES cannot see whether it is still at its path: lstat " + path + ": not a directory"
					case "another database":
						what = "the installation database was replaced or removed while it was open: something else is at " + path + " now"
					case "an older copy":
						what = "the installation database was replaced or removed while it was open: something else wrote to " + path
					}
					switch {
					case errors.Is(err, controlstate.ErrStoredUnconfirmed):
						stored++
						what = "the write was stored, but " + what
					case errors.Is(err, controlstate.ErrReplaced) && command.made:
						notStored++
					case errors.Is(err, controlstate.ErrReplaced):
						notNamed++
						what = "the installation database was replaced or removed while it was open: nothing is at " + path + ".init- now"
						err = errors.New(ownName.ReplaceAllString(err.Error(), ".init-"))
					case errors.Is(err, controlstate.ErrExists) && !command.made:
						notStored++
						want := fmt.Sprintf(command.start, dir) + "the installation database already exists: " + path +
							": ES uses it as it is, and es state mark-restored applies the restore rule to it"
						if err.Error() != want {
							t.Fatalf("got  %v\nwant %s", err, want)
						}
						continue
					default:
						continue
					}
					want := fmt.Sprintf(command.start, dir) + what + command.end
					if err.Error() != want {
						t.Fatalf("got  %v\nwant %s", err, want)
					}
				}
				if stored == 0 || (way == "another database" || way == "an older copy") && notStored == 0 {
					t.Fatalf("the database was replaced %d times after the write, and %d times before it with an answer of its own", stored, notStored)
				}
				if !command.made && way == "another database" && notNamed == 0 {
					t.Fatal("es state init never said that the file it was making is gone")
				}
			})
		}
	}
}

func trustFloorAt(t *testing.T, dir string) int64 {
	t.Helper()
	database, err := controlstate.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	floor, err := database.Floor(context.Background(), controlstate.FloorTrustSequence)
	if err != nil {
		t.Fatal(err)
	}
	return floor.Value
}

// movedDatabase is a database whose trim ends with an error.
type movedDatabase struct {
	controlstate.Database
	trim error
}

func (d movedDatabase) TrimDecisions(context.Context, int64, [32]byte) (controlstate.DecisionRange, error) {
	return controlstate.DecisionRange{}, d.trim
}

func TestTrimSaysWhatBecameOfTheEntries(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "es-state")
	StartRulesMkdir(t, dir, 0o700)
	if _, _, err := controlstate.Init(context.Background(), dir, 5); err != nil {
		t.Fatal(err)
	}
	database, err := controlstate.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	gone := fmt.Errorf("%w: nothing is there now", controlstate.ErrReplaced)
	elsewhere := fmt.Errorf("%w, but %w", controlstate.ErrStoredUnconfirmed, gone)
	for want, failure := range map[string]error{
		"trim the record: " + gone.Error() + "; nothing was removed":                                                                                       gone,
		"trim the record: " + elsewhere.Error() + "; find out what changed at that path, then run es decisions export to see which entries the record has": elsewhere,
		"trim the record: " + controlstate.ErrCommitUnknown.Error() + ": run es decisions export to see which entries it has":                              controlstate.ErrCommitUnknown,
	} {
		if line, err := esapp.TrimRecord(context.Background(), movedDatabase{database, failure}, 1, [32]byte{}); line != "" || err == nil || err.Error() != want {
			t.Errorf("got  %q, %v\nwant %s", line, err, want)
		}
	}
}
