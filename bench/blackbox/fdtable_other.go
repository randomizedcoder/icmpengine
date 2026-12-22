//go:build !linux

package main

func growFDTable(int) error { return nil }
