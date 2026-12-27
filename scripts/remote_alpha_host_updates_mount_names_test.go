package scripts_test

import "testing"

// A mount that has nothing to do with Nomad changes nothing, whatever it and
// its source are called. The kernel writes a carriage return and the line ends
// of Unicode into its table as they are, and only a line end ends a record.
func TestHostUpdatesReadsEveryNameInTheMountTable(t *testing.T) {
	t.Parallel()
	const others = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n" +
		"58 22 0:44 / /srv/m\rx rw,nosuid - fuse " + nomadProgram + " rw,user_id=1000\n" +
		"59 22 0:45 / /srv/n\u2028\u0085\x1c\v\f\xff rw - fuse a\rb rw,user_id=1000\n" +
		"60 22 0:46 / /srv/o rw - tmpfs  rw\n"
	h := newInstalledHost(t)
	h.write("/proc/self/mountinfo", others, 0o444)
	for _, args := range [][]string{{"check"}, {"install-window"}, {"run-window"}} {
		if output, code, _ := h.run(args...); code != 0 {
			t.Fatalf("%s: exit %d, %s", args[0], code, output)
		}
	}
	// The lines after them still count.
	h = newInstalledHost(t)
	h.write("/proc/self/mountinfo", others+"61 22 8:2 / "+nomadProgram+" rw - ext4 /dev/sdb1 rw\n", 0o444)
	h.wantAnotherLayout(nomadProgram + " is a mount point; unmount it, and put what it holds there")
}
