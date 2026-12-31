// Package durable changes files so that a crash leaves each of them whole.
package durable

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// ReplaceFile puts content at path in one step: a crash leaves the old file
// or the new one, never a part of one. Only the account of this process can
// read the file. It returns after both the file and its name are on disk.
func ReplaceFile(path string, content []byte) error {
	next := path + ".new"
	// A crash can leave one behind. One that stays makes the next step fail.
	_ = os.Remove(next)
	file, err := os.OpenFile(next, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(content)
	if err := errors.Join(err, syncFile(file), file.Close()); err != nil {
		return err
	}
	if err := os.Rename(next, path); err != nil {
		return err
	}
	return syncFolder(filepath.Dir(path))
}

// syncFile puts what was written to a file, or the names in a folder, on
// disk. A test replaces it to see when it is called.
var syncFile = (*os.File).Sync

func syncFolder(path string) error {
	folder, err := os.Open(path)
	if err != nil {
		return err
	}
	defer folder.Close()
	return syncFile(folder)
}

// MakeFolder makes a folder that only MAGS can enter, unless it is there, and
// returns after its name is on disk.
func MakeFolder(path string) error {
	if err := os.Mkdir(path, 0o700); err != nil {
		if there, statErr := os.Stat(path); statErr != nil || !there.IsDir() {
			return err
		}
	}
	return syncFolder(filepath.Dir(path))
}

// LockFolder makes this process the only one that uses the folder, until it
// ends or closes the file.
func LockFolder(path string) (*os.File, error) {
	lock, err := os.OpenFile(filepath.Join(path, "lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		err = errors.New("another process uses this folder: stop it first")
	}
	if err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}
