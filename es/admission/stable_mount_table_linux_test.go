//go:build linux

package admission

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func waitStableMountTableLinuxReaderClose(inotify int, stop <-chan struct{}) (bool, error) {
	buffer := make([]byte, unix.SizeofInotifyEvent)
	for {
		n, err := unix.Read(inotify, buffer)
		if err == nil {
			if n < unix.SizeofInotifyEvent {
				return false, unix.EIO
			}
			return true, nil
		}
		if err != unix.EAGAIN && err != unix.EINTR {
			return false, err
		}
		select {
		case <-stop:
			return false, nil
		case <-time.After(time.Millisecond):
		}
	}
}

func feedStableMountTableLinuxMountInfo(path string, payloads []string, inotify int, stop <-chan struct{}) error {
	for _, payload := range payloads {
		var fd int
		for {
			var err error
			fd, err = unix.Open(path, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if err == nil {
				break
			}
			if err != unix.ENXIO {
				return err
			}
			select {
			case <-stop:
				return nil
			case <-time.After(time.Millisecond):
			}
		}
		_, writeErr := unix.Write(fd, []byte(payload))
		closeErr := unix.Close(fd)
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
		closed, err := waitStableMountTableLinuxReaderClose(inotify, stop)
		if err != nil {
			return err
		}
		if !closed {
			return nil
		}
	}
	return nil
}

func TestStableMountTableLinuxMountInfoChangedMessage(t *testing.T) {
	if os.Geteuid() != 0 {
		rerunTestAsRootThroughSudo(t)
		return
	}
	oldRoot, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	oldWorkingDirectory, err := unix.Open(".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(oldRoot)
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Fchdir(oldRoot); err != nil {
			t.Errorf("return to the old root: %v", err)
		}
		if err := unix.Chroot("."); err != nil {
			t.Errorf("restore the old root: %v", err)
		}
		if err := unix.Fchdir(oldWorkingDirectory); err != nil {
			t.Errorf("return to the old working directory: %v", err)
		}
		_ = unix.Close(oldWorkingDirectory)
		_ = unix.Close(oldRoot)
	}()
	root := t.TempDir()
	for _, directory := range []string{"proc", "proc/self"} {
		if err := os.Mkdir(filepath.Join(root, directory), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mountInfo := filepath.Join(root, "proc", "self", "mountinfo")
	if err := unix.Mkfifo(mountInfo, 0o600); err != nil {
		t.Fatal(err)
	}
	inotify, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(inotify) }()
	if _, err := unix.InotifyAddWatch(inotify, mountInfo, unix.IN_CLOSE_NOWRITE); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chroot(root); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chdir("/"); err != nil {
		t.Fatal(err)
	}
	payloads := []string{
		"mountinfo reading 1\n",
		"mountinfo reading 2\n",
		"mountinfo reading 3\n",
		"mountinfo reading 4\n",
		"mountinfo reading 5\n",
	}
	stop := make(chan struct{})
	writerDone := make(chan error, 1)
	go func() {
		writerDone <- feedStableMountTableLinuxMountInfo("/proc/self/mountinfo", payloads, inotify, stop)
	}()
	got, err := readStableLinuxMountInfo()
	close(stop)
	writerErr := <-writerDone
	if writerErr != nil {
		t.Fatalf("mountinfo stand-in writer: %v", writerErr)
	}
	t.Logf("mountinfo refusal: %v", err)
	const want = "mountinfo changed during acquisition"
	if err == nil || err.Error() != want {
		t.Fatalf("mountinfo refusal = %v, want %q", err, want)
	}
	if len(got) != 0 {
		t.Fatalf("mountinfo refusal returned snapshot %q", got)
	}
}
