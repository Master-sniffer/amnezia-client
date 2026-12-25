package main

import "testing"

func TestUDPMixedFamily(t *testing.T) {
	if err := run([]string{"-self-test"}); err != nil {
		t.Fatal(err)
	}
}
