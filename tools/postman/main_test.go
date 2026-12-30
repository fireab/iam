package main

import (
	"bytes"
	"io/fs"
	"os"
	"testing"
)

// TestCollectionIsUpToDate refuses a contract or scenario change without
// `make postman`.
func TestCollectionIsUpToDate(t *testing.T) {
	repo := os.DirFS("../..")
	want, err := generate(repo)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fs.ReadFile(repo, outputFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s is not what the contract and the scenario give: run `make postman`", outputFile)
	}
}
