package main

import (
	"encoding/base64"
	"fmt"
	"testing"
)

// Temporary: prints what the generator writes, so that a push can take the
// generated files from the CI log. It fails on purpose and is removed again.
func TestZZDumpGenerated(t *testing.T) {
	src, md, err := generate("../../schema/v1.yaml", "../../contract_records_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"GO": src, "MD": md} {
		enc := base64.StdEncoding.EncodeToString(b)
		for i := 0; i*3000 < len(enc); i++ {
			end := min((i+1)*3000, len(enc))
			fmt.Printf("DUMP %s %05d %s\n", name, i, enc[i*3000:end])
		}
	}
	t.Error("dump written; remove this test")
}
