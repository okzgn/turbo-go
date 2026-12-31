// Puts turbo.windows.manifest in the files that go build links into turbo.exe, turbo_windows_<architecture>.syso. An
// executable without a manifest inside takes the one of a file next to it, which someone else may have left there.
//
// Usage, from the repository root:
//
//	go run ./internal/windowsmanifest
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
)

// architectures are those of Turbo's binaries for Windows: the machine of an object file, and how it says that a number
// is an address from the beginning of the program (IMAGE_REL_<machine>_ADDR32NB).
var architectures = map[string]struct{ machine, address uint16 }{
	"amd64": {0x8664, 3},
	"arm64": {0xaa64, 2},
}

func main() {
	for architecture := range architectures {
		object, err := objectOf(".", architecture)
		if err == nil {
			err = os.WriteFile(fileOf(".", architecture), object, 0o644) // #nosec G306 -- a file of the repository
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}

func fileOf(root string, architecture string) string {
	return root + "/turbo_windows_" + architecture + ".syso"
}

// objectOf is an object file with the manifest of the repository in root as its only resource.
func objectOf(root string, architecture string) ([]byte, error) {
	manifest, err := os.ReadFile(root + "/turbo.windows.manifest") // #nosec G304 -- a file of the repository
	if err != nil {
		return nil, err
	}
	manifest = bytes.ReplaceAll(manifest, []byte("\r\n"), []byte("\n")) // As in the repository
	const (
		manifestKind = 24 // RT_MANIFEST
		ofProgram    = 1  // CREATEPROCESS_MANIFEST_RESOURCE_ID
		folder       = 1 << 31
		directory    = 24 // Bytes of a directory with an entry
		header       = 20
		section      = 40
	)
	little := binary.LittleEndian
	var content []byte
	for _, entry := range [][2]uint32{{manifestKind, folder | directory}, {ofProgram, folder | 2*directory}, {0, 3 * directory}} { // Its kind, its number and its language
		content = append(content, make([]byte, 14)...) // IMAGE_RESOURCE_DIRECTORY
		content = little.AppendUint16(content, 1)
		content = little.AppendUint32(little.AppendUint32(content, entry[0]), entry[1])
	}
	for _, number := range []int{3*directory + 16, len(manifest), 0, 0} { // IMAGE_RESOURCE_DATA_ENTRY
		content = little.AppendUint32(content, uint32(number)) // #nosec G115 -- a small file
	}
	content = append(content, manifest...)
	content = append(content, make([]byte, -len(content)&3)...)

	size := uint32(len(content)) // #nosec G115 -- as above
	is := architectures[architecture]
	var object bytes.Buffer
	name := [8]byte{'.', 'r', 's', 'r', 'c'}
	for _, part := range []any{
		// IMAGE_FILE_HEADER
		is.machine, uint16(1), uint32(0), header + section + size + 10, uint32(1), uint32(0),
		// IMAGE_SECTION_HEADER: with data, to read
		name, uint32(0), uint32(0), size, uint32(header + section), header + section + size, uint32(0), uint16(1), uint16(0), uint32(0x40000040),
		content,
		// IMAGE_RELOCATION: the data entry says where the manifest is from the beginning of the section, and it has to be
		// from that of the program
		uint32(3 * directory), uint32(0), is.address,
		// IMAGE_SYMBOL: that of the section
		name, uint32(0), uint16(1), uint16(0), uint8(3), uint8(0),
		uint32(4), // Without names longer than 8 characters
	} {
		if err := binary.Write(&object, little, part); err != nil {
			return nil, err
		}
	}
	return object.Bytes(), nil
}
