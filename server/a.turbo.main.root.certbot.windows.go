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
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
	return len(request.Names) <= maxCertificateNames && validSiteFolder(request.Folder) && !strings.Contains(request.Folder, "/") &&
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

// changedByOthers says who could change a program that this process is going to run, or "": anyone, the web process or
// the user of a site.
func (server *rootServer) changedByOthers(program string) string {
	real, err := filepath.EvalSymlinks(program)
	if err != nil {
		return "the system doesn't say where " + program + " is"
	}
	for _, path := range []string{program, filepath.Dir(program), real, filepath.Dir(real)} {
		list, err := fileAccess(path)
		if err != nil {
			return "the permissions of " + path + " can't be read"
		}
		const changes = 0x2 | 0x4 | accessDeleteBelow | accessDelete | accessWriteList | accessWriteOwner // To write it, or put something in it
		if list.open || slices.ContainsFunc(list.entries, func(entry accessEntry) bool {
			return entry.flags&onlyBelow == 0 && (entry.forMany() || entry.who == server.web.id || server.ofSites(entry.who)) && entry.kind == entryAllow && specificAccess(entry.mask)&changes != 0
		}) {
			return "users that aren't administrators can change " + path
		}
	}
	return ""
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
