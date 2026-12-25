//go:build !linux

package main

func clockRate() (ppm float64, ok bool, err error) { return 0, false, nil }
