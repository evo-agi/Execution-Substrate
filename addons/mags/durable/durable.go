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
// read the file. It returns after both the file and its name are on disk. A try
// that fails leaves no second file behind.
func ReplaceFile(path string, content []byte) error {
	next := path + ".new"
	// A crash can leave one behind. One that stays makes the next step fail.
	_ = os.Remove(next)
	// A try that does not fit would take the last room from all other files
	// for as long as it lasts, so it does not begin. It is one more file: an old
	// one has its place already.
	if fits, err := hasRoom(filepath.Dir(path), int64(len(content)), 1); err == nil && !fits {
		return &os.PathError{Op: "write", Path: next, Err: syscall.ENOSPC}
	}
	file, err := os.OpenFile(next, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(content)
	if err == nil {
		err = syncFile(file)
	}
	err = errors.Join(err, file.Close())
	if err == nil {
		err = os.Rename(next, path)
	}
	if err != nil {
		_ = os.Remove(next) // at once, because others can need its room
		return err
	}
	return syncFolder(filepath.Dir(path))
}

// hasRoom is HasSpace. A test replaces it to fill the disk.
var hasRoom = HasSpace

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
