//go:build !unix

package historysync

func mkfifo(string) {}
