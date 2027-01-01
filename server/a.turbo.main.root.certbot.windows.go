//go:build windows

/*
Turbo - An HTTP web server with a visual management interface.
Copyright (C) 2026 OKZGN

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please visit one of the following:
- https://okzgn.com/#contact
- https://okzgn.github.io/#contact
*/

package server

// Certbot, which on Windows needs an administrator: the administrator process runs it for the web one, in the data
// folder. What the web process says of it is checked again, and the certificate goes back in the answer: Certbot lets
// only the administrators read the key.

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// maxCertificateNames is how many names a certificate of Let's Encrypt can have.
const maxCertificateNames = 100

// certbotRun is the attempt of Certbot in progress in the administrator process: one at a time.
type certbotRun struct {
	turn   sync.Mutex
	mutex  sync.Mutex // Guards cancel
	cancel context.CancelFunc
}

// validCertbot says whether a request is one that the web process makes: the names of a certificate, or none.
func (request *rootRequest) validCertbot() bool {
	for _, name := range request.Names {
		host := strings.TrimPrefix(name, "*.")
		if host == "" || host[0] == '-' || len(name) > 253 {
			return false
		}
		if valid, _ := hostOk(host); !valid {
			return false
		}
	}
	return len(request.Names) <= maxCertificateNames && (request.Folder == panelCertDirName || validSiteFolder(request.Folder) && !strings.Contains(request.Folder, "/")) &&
		(request.Adapter == "" || validCertbotAdapter.MatchString(request.Adapter)) && (len(request.Names) == 0 || request.Email != "" && certbotEmailProblem(request.Email) == "")
}

// certbot runs Certbot for the web process: it says whether it can be run or, with names, issues their certificate.
func (server *rootServer) certbot(request rootRequest) (answer rootMessage, err error) {
	server.certbotRun.turn.Lock()
	defer server.certbotRun.turn.Unlock()
	program, err := exec.LookPath("certbot")
	if err != nil {
		answer.Error = certbotMissing
		return answer, nil
	}
	if problem := server.changedByOthers(program); problem != "" {
		return answer, errors.New("Certbot isn't run, as this process is of an administrator, and " + problem + ". Install it in a folder that only administrators can change, as " + filepath.FromSlash(putSlash(os.Getenv("ProgramFiles"))+"Certbot"))
	}
	if problem := certbotDefaultsProblem(certbotDefaultFolder, certbotDefaultOwners); problem != "" {
		return answer, errors.New("Certbot isn't run, as this process is of an administrator, and Certbot reads " + certbotDefaultFolder + `\cli.ini: ` + problem + ". " + certbotDefaultsHint(certbotDefaultFolder))
	}
	certbotProgram = program
	job := certbotJob{names: request.Names, email: request.Email, adapter: request.Adapter, webroot: sitesWebroot(), certDir: certificatesFolder() + request.Folder, site: request.Folder != panelCertDirName}
	ctx, cancel := context.WithTimeout(context.Background(), certbotTimeLimitFor(job))
	defer cancel()
	server.certbotRun.mutex.Lock()
	server.certbotRun.cancel = cancel
	server.certbotRun.mutex.Unlock()
	if len(job.names) == 0 {
		if reason := certbotProblem(ctx, job); reason != "" {
			return answer, errors.New(reason)
		}
		return answer, nil
	}
	chainPath, keyPath, reason := issueCertificate(ctx, job)
	if reason != "" {
		return answer, errors.New(reason)
	}
	if answer.Chain, err = os.ReadFile(chainPath); err == nil { // #nosec G304 -- what Certbot has just left in the data folder
		answer.Key, err = os.ReadFile(keyPath) // #nosec G304 -- as above
	}
	return answer, err
}

// stopCertbotRun cancels the attempt in progress: the web process stops.
func (server *rootServer) stopCertbotRun() {
	server.certbotRun.mutex.Lock()
	defer server.certbotRun.mutex.Unlock()
	if server.certbotRun.cancel != nil {
		server.certbotRun.cancel()
	}
}

// certbotDefaultFolder is where Certbot on Windows looks for its configuration, cli.ini, whatever folders it is given,
// and certbotDefaultOwners who may own and change it. The tests have their own.
var (
	certbotDefaultFolder = `C:\Certbot`
	certbotDefaultOwners = []securityID{systemID, administratorsID}
)

// certbotDefaultsHint is what an administrator can do when Certbot can't be run with folder. The commands work as
// written in both shells (unquoted, PowerShell reads (OI) as an expression), and take the owner and the permissions
// that others have, which /grant:r alone doesn't.
func certbotDefaultsHint(folder string) string {
	return "Delete " + folder + " if nothing of yours is there. If you keep it, check first what its cli.ini says, as Certbot does it as an administrator, and give it to the administrators only, from a terminal of an administrator: icacls " +
		folder + " /setowner *S-1-5-32-544 /t, then icacls " + folder + " /reset /t, then icacls " + folder + ` /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"`
}

// certbotDefaultsProblem makes folder, certbotDefaultFolder, for trusted only if it isn't there, and says why Certbot
// can't be run with it, or "": any user can make a folder in C:\, and what its cli.ini says, hooks too, Certbot would
// do as an administrator. Only trusted may own it, or change it and its cli.ini.
func certbotDefaultsProblem(folder string, trusted []securityID) string {
	if err := makeFolderFor(folder, trusted); err != nil {
		return "it can't be made: " + err.Error()
	}
	const changes = 0x2 | 0x4 | accessDeleteBelow | accessDelete | accessWriteList | accessWriteOwner
	for _, path := range []string{folder, folder + `\cli.ini`} {
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) && path != folder {
			continue
		}
		if err != nil || path == folder && !info.IsDir() || path != folder && !info.Mode().IsRegular() {
			return path + " is a link, or can't be looked at"
		}
		list, err := fileAccess(path)
		if err != nil {
			return "the permissions of " + path + " can't be read"
		}
		if !slices.Contains(trusted, list.owner) {
			return path + " belongs to someone that isn't an administrator"
		}
		if list.open || slices.ContainsFunc(list.entries, func(entry accessEntry) bool {
			return entry.kind != entryDeny && entry.flags&onlyBelow == 0 && entry.who != ownerRightsID && !slices.Contains(trusted, entry.who) && specificAccess(entry.mask)&changes != 0
		}) {
			return "users that aren't administrators can change " + path
		}
	}
	return ""
}

// makeFolderFor makes a folder that only owners can use, unless it is there.
func makeFolderFor(folder string, owners []securityID) error {
	list := accessList{owner: administratorsID, protected: true}
	for _, who := range owners {
		list.entries = append(list.entries, allow(who, accessAll, allBelow))
	}
	name, err := syscall.UTF16PtrFromString(folder)
	if err != nil {
		return err
	}
	for {
		descriptor := list.security()
		attributes := &syscall.SecurityAttributes{SecurityDescriptor: uintptr(unsafe.Pointer(&descriptor[0]))} // #nosec G103 -- kept until the call ends
		attributes.Length = uint32(unsafe.Sizeof(*attributes))
		err = syscall.CreateDirectory(name, attributes)
		runtime.KeepAlive(descriptor)
		switch {
		case err == nil || errors.Is(err, fs.ErrExist):
			return nil
		case errors.Is(err, syscall.Errno(1307)) && list.owner != "": // ERROR_INVALID_OWNER: the one that made it, then
			list.owner = ""
		default:
			return err
		}
	}
}

// To write in a file, or make a file or a folder in a folder: FILE_WRITE_DATA and FILE_APPEND_DATA.
const accessAdd = 0x2 | 0x4

// changedByOthers says who could change a program that this process is going to run, or "": anyone, the web process or
// the user of a site, who could also leave a library next to it.
func (server *rootServer) changedByOthers(program string) string {
	real, err := filepath.EvalSymlinks(program)
	if err != nil {
		return "the system doesn't say where " + program + " is"
	}
	for _, path := range []string{program, real} {
		if path, err := server.replacedByOthers(path, accessAdd); err != nil {
			return "the permissions of " + path + " can't be read"
		} else if path != "" {
			return "users that aren't administrators can change " + path
		}
	}
	return ""
}

// programOfOthers is what lets others put another program in the place of this one, or "". What they add next to it
// does nothing: it has its manifest inside, and looks for no library there.
func (server *rootServer) programOfOthers() string {
	started, _ := os.Executable()
	for _, path := range []string{started, filepath.FromSlash(programOnDisk())} {
		if path, err := server.replacedByOthers(path, 0); err == nil && path != "" {
			return path
		}
	}
	return ""
}

// replacedByOthers is what lets others put another program in the place of one, or "": the file, or one of the folders
// that it is in, which they could rename, or do next to it what inFolder says. In C:\, every user can change a folder
// made by hand.
func (server *rootServer) replacedByOthers(program string, inFolder uint32) (string, error) {
	const changes = accessDelete | accessWriteList | accessWriteOwner
	for path, access := program, uint32(accessAdd|changes); ; {
		list, err := fileAccess(path)
		if err != nil || server.letsOthers(list, access) {
			return path, err
		}
		above := filepath.Dir(path)
		if above == path {
			return "", nil
		}
		access = accessDeleteBelow | changes
		if path == program {
			access |= inFolder
		}
		if path = above; path == filepath.Dir(path) { // The root of a disk, which nobody can rename
			access &^= accessDelete
		}
	}
}

// letsOthers says whether a list gives some of the rights of access to who isn't an administrator: anyone, the web
// process or the user of a site. An entry of an app gives its user nothing.
func (server *rootServer) letsOthers(list accessList, access uint32) bool {
	return list.open || slices.ContainsFunc(list.entries, func(entry accessEntry) bool {
		return entry.flags&onlyBelow == 0 && (entry.forMany() && !entry.who.ofApp() || entry.who == server.web.id || server.ofSites(entry.who)) && entry.kind == entryAllow && specificAccess(entry.mask)&access != 0
	})
}

// askForCertbot is certbotOfRoot: it has the administrator process run Certbot, and stops it when ctx ends.
func askForCertbot(ctx context.Context, job certbotJob) (chain []byte, key []byte, reason string) {
	answered := make(chan struct{})
	defer close(answered)
	go func() {
		select {
		case <-ctx.Done():
			_, _ = rootProcess.ask(rootRequest{Do: "certbot-stop"}) // Its own answer says that it was stopped
		case <-answered:
		}
	}()
	answer, err := rootProcess.ask(rootRequest{Do: "certbot", Folder: filepath.Base(job.certDir), systemRequest: systemRequest{Names: job.names, Email: job.email, Adapter: job.adapter}})
	if err != nil {
		return nil, nil, err.Error()
	}
	return answer.Chain, answer.Key, ""
}
