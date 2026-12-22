package main

import "syscall"

// growFDTable makes the kernel size this process's file descriptor table for
// n descriptors now. Otherwise the table grows as connections open, and each
// growth waits for an RCU grace period while every thread that wants a new
// descriptor is held. Go calls socket() without releasing its scheduler slot,
// so those waits stall the whole driver and requests start late.
func growFDTable(n int) error {
	if n <= 0 {
		return nil
	}
	if err := syscall.Dup3(0, n-1, 0); err != nil {
		return err
	}
	return syscall.Close(n - 1)
}
