package iamtest_test

import "testing"

// nopT lets examples use helpers that want a testing.TB: it fails by panicking.
type nopT struct{ testing.TB }

func (nopT) Helper()                   {}
func (nopT) Cleanup(func())            {} // an example's issuer lives until the process ends
func (nopT) Fatalf(f string, _ ...any) { panic(f) }
