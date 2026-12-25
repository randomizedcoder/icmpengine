package main

import "syscall"

// clockRate is how far the system clock's rate is set off, in parts per
// million. It only reads the setting.
func clockRate() (ppm float64, ok bool, err error) {
	var t syscall.Timex // Modes 0: change nothing
	if _, err := syscall.Adjtimex(&t); err != nil {
		return 0, false, err
	}
	return ratePPM(int64(t.Tick), int64(t.Freq)), true, nil //nolint:unconvert // int32 on 32-bit systems
}
