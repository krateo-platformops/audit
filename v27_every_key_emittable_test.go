package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// v0.27.0 (rc.2). Check enforced two keys that Emit could not write, because
// Event had no field for them; the tests built the attributes by hand and never
// went through Emit. This test closes the class: every key of the schema that
// some writer other than the gateway's may write must be written by code that
// is NOT the checker or the schema's own tables, that is by the emit path, or it
// stands on notEmitted with its reason.
//
// The gateway writer is the collector's projection of the gateway's own logs
// (krateo.audit.gateway.*, asserted agent host): not this package's Emit.
// A key replaced by another (the v0.3 keys) is written by the dual-write from
// the key that replaced it, which the legacy tests cover.
var notEmitted = map[string]string{
	// Add a key here only with the reason it is written elsewhere than by Emit.
}

func TestEveryKeyIsWrittenByTheEmitPath(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no source files: %v", err)
	}
	used := map[string]bool{}
	for _, f := range files {
		switch {
		case strings.HasSuffix(f, "_test.go"), f == "schema_gen.go", f == "check.go", f == "schema.go":
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		tree, err := parser.ParseFile(token.NewFileSet(), f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(tree, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && strings.HasPrefix(id.Name, "Key") {
				used[id.Name] = true
			}
			return true
		})
	}
	goName := keyConstants(t) // key name -> its Go constant
	var missing []string
	for _, k := range Keys() {
		if k.ReplacedBy != "" {
			continue
		}
		writable := slices.ContainsFunc(Writers(), func(w Writer) bool { return w != WriterGateway && k.Writers[w].Level > LevelNotEstablished })
		if !writable {
			continue
		}
		c, ok := goName[k.Name]
		if !ok {
			t.Errorf("%s: no Go constant found", k.Name)
			continue
		}
		if _, ok := notEmitted[k.Name]; ok {
			continue
		}
		if !used[c] {
			missing = append(missing, k.Name)
		}
	}
	if len(missing) > 0 {
		t.Errorf("keys no code of the emit path writes (give Event a field, or list the key in notEmitted with the reason): %v", missing)
	}
	for k, why := range notEmitted {
		if why == "" {
			t.Errorf("notEmitted[%q] has no reason", k)
		}
	}
}

// keyConstants maps each key name to its Key* constant, read from schema_gen.go.
func keyConstants(t *testing.T) map[string]string {
	t.Helper()
	tree, err := parser.ParseFile(token.NewFileSet(), "schema_gen.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	ast.Inspect(tree, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 || !strings.HasPrefix(vs.Names[0].Name, "Key") {
			return true
		}
		if lit, ok := vs.Values[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			out[strings.Trim(lit.Value, "\"`")] = vs.Names[0].Name
		}
		return true
	})
	return out
}
