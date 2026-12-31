//go:build windows

package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// The accounts of these tests aren't in the system: a list may have any number.
func testAccount(number uint32) securityID { return ownID().withNumber(number) }

// listOf is an access list from its text (SDDL).
func listOf(t testing.TB, text string) accessList {
	t.Helper()
	descriptor, err := descriptorOf(text)
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	list, err := parseSecurity(descriptor)
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return list
}

func setAccess(t testing.TB, path string, list accessList) {
	t.Helper()
	name, _ := syscall.UTF16PtrFromString(path)
	handle, err := syscall.CreateFile(name, accessWriteList, 7, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(path, err)
	}
	defer syscall.CloseHandle(handle)
	if err := setHandleAccess(handle, list); err != nil {
		t.Fatal(path, err)
	}
}

func accessOf(t testing.TB, path string) accessList {
	t.Helper()
	list, err := fileAccess(path)
	if err != nil {
		t.Fatal(path, err)
	}
	return list
}

func show(entries []accessEntry) string {
	var lines []string
	for _, entry := range entries {
		lines = append(lines, entry.String())
	}
	return strings.Join(lines, "\n")
}

func (entry accessEntry) String() string {
	kind := "allow"
	if entry.kind == entryDeny {
		kind = "deny"
	}
	flags := ""
	for i, name := range []string{"OI", "CI", "NP", "IO", "ID"} {
		if entry.flags&(1<<i) != 0 {
			flags += " " + name
		}
	}
	return "  " + kind + " " + entry.who.String() + " 0x" + strings.ToUpper(strconvHex(entry.mask)) + flags
}

func strconvHex(number uint32) string {
	const digits = "0123456789abcdef"
	text := ""
	for ; number > 0; number >>= 4 {
		text = string(digits[number&15]) + text
	}
	return text
}

// A list is written as it was read, and Windows reads the same in it.
func TestAccessListRoundTrip(t *testing.T) {
	own := ownID().String()
	for _, text := range []string{
		"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a0;;;BU)",
		"O:" + own + "D:AI(D;OI;WD;;;WD)(A;CIIO;0x1301bf;;;" + own + ")(A;OICIID;FR;;;S-1-3-4)",
		"D:P",
	} {
		list := listOf(t, text)
		again, err := parseSecurity(list.security())
		if err != nil || again.owner != list.owner || again.protected != list.protected || !slices.Equal(again.entries, list.entries) {
			t.Errorf("%s is read again as %v, %+v", text, err, again)
		}
		file := filepath.Join(t.TempDir(), "file")
		os.WriteFile(file, nil, 0600)
		kept := list
		kept.owner = ""
		kept.entries = append(kept.entries, allow(ownID(), accessAll, 0)) // Otherwise the test couldn't delete it
		setAccess(t, file, kept)
		if got := accessOf(t, file); got.protected != list.protected || !slices.Equal(got.entries, kept.entries) {
			t.Errorf("%s: Windows keeps\n%s\nand not\n%s", text, show(got.entries), show(kept.entries))
		}
	}
	if list := listOf(t, "O:BA"); !list.open {
		t.Error("a descriptor without a list isn't taken as open to everyone")
	}
	for _, broken := range [][]byte{nil, make([]byte, 19), make([]byte, 20), append([]byte{1, 0, 4, 0x80, 200, 0, 0, 0}, make([]byte, 40)...), append([]byte{1, 0, 4, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 2, 0, 255, 0, 9, 0}, make([]byte, 4)...)} {
		if list, err := parseSecurity(broken); err == nil && !list.open {
			t.Errorf("%v is read as %+v", broken, list)
		}
	}
}

func FuzzParseSecurity(f *testing.F) {
	f.Add(listOf(f, "O:BAD:P(A;OICI;FA;;;SY)(D;;0x1200a0;;;BU)").security())
	f.Fuzz(func(t *testing.T, descriptor []byte) {
		list, err := parseSecurity(descriptor)
		if err != nil || list.open || !list.fits() {
			return
		}
		again, err := parseSecurity(list.security())
		if err != nil || !slices.Equal(again.entries, list.entries) || again.owner != list.owner {
			t.Errorf("%v is read again as %v, %+v", list, err, again)
		}
	})
}

// What is worked out that something inherits is what Windows gives to a file made there.
func TestInheritedAccess(t *testing.T) {
	own, other := ownID().String(), testAccount(4001).String()
	for _, text := range []string{
		"(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;" + other + ")",
		"(A;OI;FR;;;" + other + ")(A;CI;0x1200a9;;;BU)",
		"(A;OIIO;FR;;;" + other + ")(A;CIIO;0x1200a9;;;BU)(A;OICIIO;0x1200a9;;;WD)",
		"(A;OINP;FR;;;" + other + ")(A;CINP;0x1200a9;;;BU)(A;OICINP;0x1200a9;;;WD)",
		"(D;OICI;0x100;;;" + other + ")(A;OICI;FA;;;SY)",
		"(A;;FA;;;" + other + ")",
		"(A;OICIIO;0x1301bf;;;S-1-3-4)(A;OICI;0x1200a9;;;" + other + ")",
		"(A;OICIIO;0x1301bf;;;" + other + ")(A;OICI;0x1200a9;;;" + other + ")", // One that has the other
		"(A;OICI;0x1200a9;;;" + other + ")(A;OICIIO;0x1301bf;;;" + other + ")", // In the other order
		"(A;OICI;0x1200a9;;;" + other + ")(A;OICI;0x100116;;;" + other + ")",
		"(A;OICI;0x1200a9;;;" + other + ")(A;OICI;0x1200a9;;;" + other + ")",
		"(A;OI;0x1301bf;;;" + other + ")(A;OICI;0x1200a9;;;" + other + ")",
		"(D;OICI;0x1301bf;;;" + other + ")(D;OICI;0x1200a9;;;" + other + ")(A;OICI;0x1200a9;;;" + other + ")",
	} {
		dir := t.TempDir()
		list := listOf(t, "D:P"+text+"(A;OICI;FA;;;"+own+")")
		setAccess(t, dir, list)
		inside := filepath.Join(dir, "folder")
		os.Mkdir(inside, 0700)
		file, deeper := filepath.Join(dir, "file"), filepath.Join(inside, "file")
		os.WriteFile(file, nil, 0600)
		os.WriteFile(deeper, nil, 0600)
		folder := accessList{entries: list.below(true)}
		for _, test := range []struct {
			path   string
			wanted []accessEntry
		}{{file, list.below(false)}, {inside, folder.entries}, {deeper, folder.below(false)}} {
			if got := accessOf(t, test.path); !slices.Equal(got.entries, test.wanted) {
				t.Errorf("%s: %s inherits\n%s\nand not\n%s", text, filepath.Base(test.path), show(got.entries), show(test.wanted))
			}
		}
	}
}

func junction(t *testing.T, link string, target string) {
	t.Helper()
	if output, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, output)
	}
}

// A walk leaves each thing as if it had been made in its folder, follows no link, and doesn't touch a file that has
// another name elsewhere.
func TestAccessWalk(t *testing.T) {
	base := t.TempDir()
	dir, outside := filepath.Join(base, "dir"), filepath.Join(base, "outside")
	for _, folder := range []string{dir + `\a\b\c`, dir + `\marked\in`, outside} {
		os.MkdirAll(folder, 0700)
	}
	before := accessList{protected: true, entries: []accessEntry{allow(ownID(), accessAll, allBelow), allow(everyoneID, accessRead, allBelow)}}
	setAccess(t, outside, before)
	for _, file := range []string{dir + `\1`, dir + `\a\2`, dir + `\a\b\3`, dir + `\a\b\c\4`, dir + `\marked\5`, dir + `\marked\in\6`, outside + `\moved`, outside + `\linked`, outside + `\kept`} {
		os.WriteFile(file, []byte("x"), 0600)
	}
	setAccess(t, dir+`\a\2`, accessList{protected: true, entries: []accessEntry{allow(ownID(), accessAll, 0)}})
	setAccess(t, dir+`\a\b\3`, accessList{entries: []accessEntry{allow(everyoneID, accessRead, 0), allow(ownID(), accessAll, 0)}})
	if err := os.Rename(outside+`\moved`, dir+`\a\moved`); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside+`\linked`, dir+`\a\linked`); err != nil {
		t.Fatal(err)
	}
	junction(t, dir+`\a\junction`, outside)
	untouched := []string{outside, outside + `\linked`, outside + `\kept`}
	var were []accessList
	for _, path := range untouched {
		were = append(were, accessOf(t, path))
	}

	user := testAccount(4001)
	list := accessList{protected: true, entries: []accessEntry{allow(ownID(), accessAll, allBelow), allow(user, accessRead, allBelow)}}
	setAccess(t, dir, list)
	run := func(walk *accessWalk) {
		t.Helper()
		handle, err := openFolderPath(dir, accessReadControl|fileListFolder)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.CloseHandle(handle)
		walk.inside(handle, list, "")
	}
	walk := &accessWalk{own: func(path string, folder bool) []accessEntry {
		if path == "marked" && folder {
			return markedEntries(user)
		}
		return nil
	}}
	run(walk)
	if walk.left.count != 1 || !strings.HasPrefix(walk.left.example, "a/linked") {
		t.Errorf("left as they are: %d, as %s; expected only the file with two names", walk.left.count, walk.left.example)
	}
	for i, path := range untouched {
		if now := accessOf(t, path); now.protected != were[i].protected || !slices.Equal(now.entries, were[i].entries) {
			t.Errorf("%s, out of the folder, has now\n%s", path, show(now.entries))
		}
	}
	os.WriteFile(dir+`\new`, nil, 0600)
	os.Mkdir(dir+`\new folder`, 0700)
	file, folder := accessOf(t, dir+`\new`).entries, accessOf(t, dir+`\new folder`).entries
	for _, path := range []string{`\1`, `\a\2`, `\a\b\3`, `\a\b\c\4`, `\a\moved`} {
		if got := accessOf(t, dir+path); got.protected || !slices.Equal(got.entries, file) {
			t.Errorf("%s has\n%s\nand a new file\n%s", path, show(got.entries), show(file))
		}
	}
	for _, path := range []string{`\a`, `\a\b`, `\a\b\c`} {
		if got := accessOf(t, dir+path); !slices.Equal(got.entries, folder) {
			t.Errorf("%s has\n%s\nand a new folder\n%s", path, show(got.entries), show(folder))
		}
	}
	os.WriteFile(dir+`\marked\new`, nil, 0600)
	if got, wanted := accessOf(t, dir+`\marked\5`).entries, accessOf(t, dir+`\marked\new`).entries; !slices.Equal(got, wanted) || !slices.Contains(got, allow(user, accessModify, inherited)) {
		t.Errorf("a file of a marked folder has\n%s\nand a new one\n%s", show(got), show(wanted))
	}

	again := &accessWalk{own: walk.own}
	run(again)
	if again.changed != 0 {
		t.Errorf("a second time, %d things weren't right", again.changed)
	}
	setAccess(t, dir+`\a\b\3`, accessList{entries: append([]accessEntry{allow(everyoneID, accessRead, 0)}, file...)})
	setAccess(t, dir+`\a\2`, accessList{protected: true, entries: []accessEntry{allow(ownID(), accessAll, 0)}})
	keeping := &accessWalk{keep: true}
	run(keeping)
	if got := accessOf(t, dir+`\a\b\3`); !slices.Contains(got.entries, allow(everyoneID, accessRead, 0)) || !slices.Contains(got.entries, file[0]) {
		t.Errorf("keeping what each one has of its own, a file has\n%s", show(got.entries))
	}
	if got := accessOf(t, dir+`\a\2`); !got.protected || len(got.entries) != 1 {
		t.Errorf("keeping what each one has of its own, a file that inherited nothing has\n%s", show(got.entries))
	}
}

// What is opened from a folder is in it: a link on the way is an error, and at the end it is the link that is opened.
func TestOpenInside(t *testing.T) {
	base := t.TempDir()
	os.MkdirAll(base+`\dir\a\b`, 0700)
	os.MkdirAll(base+`\outside\b`, 0700)
	os.WriteFile(base+`\dir\a\file`, nil, 0600)
	junction(t, base+`\dir\link`, base+`\outside`)
	dir, err := openFolderPath(base+`\dir`, fileListFolder)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(dir)
	for path, wanted := range map[string]string{"a": "folder", "a/b": "folder", `a\file`: "file", "link": "link", "link/b": "", "..": "", "a/../../outside": "", "nothing": "", "a/file/b": ""} {
		handle, err := openInside(dir, path, accessReadControl)
		got := ""
		if err == nil {
			opened, err := lookAtHandle(handle)
			switch {
			case err != nil:
				got = err.Error()
			case opened.link:
				got = "link"
			case opened.folder:
				got = "folder"
			default:
				got = "file"
			}
			syscall.CloseHandle(handle)
		}
		if got != wanted {
			t.Errorf("%s opens %q (%v); expected %q", path, got, err, wanted)
		}
	}
	names, err := folderNames(dir)
	if slices.Sort(names); err != nil || !slices.Equal(names, []string{"a", "link"}) {
		t.Errorf("the folder has %v, %v", names, err)
	}
	if real, err := realFolder(base + `\dir\link\b`); err != nil || !sameDir(real, base+`\outside\b`) || strings.Contains(real, "link") || strings.Contains(real, `\`) {
		t.Errorf("a folder through a link is %q, %v", real, err)
	}
}
