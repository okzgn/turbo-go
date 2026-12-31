package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

const repository = "../.."

// The files that go build links have the manifest of the repository.
func TestManifestInTheRepository(t *testing.T) {
	for architecture := range architectures {
		wanted, err := objectOf(repository, architecture)
		if err != nil {
			t.Fatal(err)
		}
		if there, err := os.ReadFile(fileOf(repository, architecture)); err != nil || !bytes.Equal(there, wanted) {
			t.Errorf("%s isn't what turbo.windows.manifest gives (%v): run go run ./internal/windowsmanifest", fileOf(repository, architecture), err)
		}
	}
}

// A program built from the repository has it as the manifest that Windows looks for.
func TestManifestInTheProgram(t *testing.T) {
	manifest, err := os.ReadFile(repository + "/turbo.windows.manifest")
	if err != nil {
		t.Fatal(err)
	}
	manifest = bytes.ReplaceAll(manifest, []byte("\r\n"), []byte("\n"))
	for architecture := range architectures {
		t.Run(architecture, func(t *testing.T) {
			t.Parallel()
			folder := t.TempDir()
			object, err := os.ReadFile(fileOf(repository, architecture))
			if err != nil {
				t.Fatal(err)
			}
			for name, content := range map[string]string{"go.mod": "module program\n", "main.go": "package main\n\nfunc main() {}\n", filepath.Base(fileOf("", architecture)): string(object)} {
				if err := os.WriteFile(filepath.Join(folder, name), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			build := exec.Command("go", "build", "-o", "program.exe", ".")
			build.Dir = folder
			build.Env = append(os.Environ(), "GOOS=windows", "GOARCH="+architecture, "CGO_ENABLED=0", "GOWORK=off", "GOFLAGS=")
			if output, err := build.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, output)
			}
			program, err := pe.Open(filepath.Join(folder, "program.exe"))
			if err != nil {
				t.Fatal(err)
			}
			defer program.Close()
			section := program.Section(".rsrc")
			if section == nil {
				t.Fatal("without resources")
			}
			content, err := section.Data()
			if err != nil {
				t.Fatal(err)
			}
			at := uint32(0)
			for _, id := range []uint32{24, 1, 0} { // RT_MANIFEST, of the program, in any language
				if got := binary.LittleEndian.Uint32(content[at+16:]); got != id {
					t.Fatalf("the resource is %d and not %d", got, id)
				}
				at = binary.LittleEndian.Uint32(content[at+20:]) &^ (1 << 31)
			}
			start, size := binary.LittleEndian.Uint32(content[at:])-section.VirtualAddress, binary.LittleEndian.Uint32(content[at+4:])
			if got := content[start : start+size]; !bytes.Equal(got, manifest) {
				t.Errorf("the manifest of the program is %q", got)
			}
		})
	}
}
