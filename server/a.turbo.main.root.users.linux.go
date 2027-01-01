//go:build linux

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

// The accounts of the users of the sites (a.turbo.main.root.users.go), on Linux.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultDataFolder = "/var/lib/turbo"

	// The numbers that the users of the sites may have (accountNumbers)
	lowestSiteNumber, highestSiteNumber = 50000, 99999
)

// siteUsersSystem is what siteUsers needs only on Linux.
type siteUsersSystem struct {
	first, last uint32
	onlyNumbers string        // Why the users don't have an account in the system; "" if they have it
	sites       func() string // The sites directory, once there is one

	// What freeNumber found before, guarded by accounts: the numbers that accounts of the system have, and the
	// numbersOfFolders of a directory, with until when they are of use
	ofSystem     map[uint32]bool
	folders      map[uint32]bool
	foldersOf    string
	foldersUntil time.Time
}

func (account siteUser) systemUser() systemUser {
	return systemUser{name: account.Name, uid: account.ID, gid: account.ID}
}

// openSiteUsers opens the data folder and reads the list. Its error is why the sites can't have users.
func openSiteUsers(web systemUser) (*siteUsers, error) {
	data, _, _ := strings.Cut(os.Getenv("STATE_DIRECTORY"), ":") // systemd's, which may be several
	if data == "" {
		data = defaultDataFolder
	}
	if !filepath.IsAbs(data) {
		return nil, errors.New("STATE_DIRECTORY, the data folder, isn't a whole path")
	}
	data = filepath.Clean(data)
	unusable := func(err error) error {
		var path *fs.PathError
		if errors.As(err, &path) {
			err = path.Err
		}
		return errors.New("the data folder " + data + " can't be used (" + err.Error() + ")")
	}
	if err := os.MkdirAll(data, 0o711); err != nil { // #nosec G301 G703 -- the users of the sites go through it to their home folders. Whoever starts Turbo chooses it
		return nil, unusable(err)
	}
	inside, err := os.OpenRoot(data)
	if err != nil {
		return nil, unusable(err)
	}
	info, err := inside.Stat(".")
	if status, ok := sysStat(info); err == nil && (!ok || status.Uid != 0 || info.Mode().Perm()&0o022 != 0) {
		err = errors.New("it has to belong to root, and no one else be able to write in it")
	}
	if err == nil && info.Mode().Perm()&0o011 != 0o011 {
		err = inside.Chmod(".", info.Mode().Perm()|0o011)
	}
	if err != nil {
		_ = inside.Close()
		return nil, unusable(err)
	}
	lock, err := inside.OpenFile(lockFileName, os.O_CREATE|os.O_RDWR, 0o600)
	if err == nil {
		if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) { // #nosec G115 -- a descriptor
			err = errors.New("another Turbo is using it, and each one needs its own: STATE_DIRECTORY names it")
		}
	}
	users := &siteUsers{data: data, inside: inside, lock: lock, web: web, made: map[string]bool{}}
	users.first, users.last = accountNumbers()
	users.ofSystem = map[uint32]bool{}
	if err == nil {
		err = users.read()
	}
	if err != nil {
		_ = inside.Close()
		if lock != nil {
			_ = lock.Close()
		}
		return nil, unusable(err)
	}
	for _, name := range []string{"groupadd", "useradd"} {
		if _, err := systemTool(name); err != nil {
			users.onlyNumbers = "there is no " + name
		}
	}
	const writes = 2 // W_OK
	if err := syscall.Access("/etc", writes); err != nil && users.onlyNumbers == "" {
		users.onlyNumbers = "/etc can't be changed: " + err.Error()
	}
	if users.onlyNumbers != "" {
		slog.Info("The users of the sites are only numbers, without an account in the system: they are isolated all the same", "reason", users.onlyNumbers)
	}
	return users, nil
}

// accountNumbers are the numbers for the accounts that Turbo makes, of a range that systems give to no one. Where
// numbers end at 65535, as in some containers, of another one.
func accountNumbers() (first uint32, last uint32) {
	if mapped, err := os.ReadFile("/proc/self/uid_map"); err == nil && lastMappedID(string(mapped)) < highestSiteNumber {
		return lowestSiteNumber, 59999
	}
	return 65536, highestSiteNumber
}

func siteNumber(number uint32) bool { return number >= lowestSiteNumber && number <= highestSiteNumber }

// validNumber says whether an account of the list can have a number.
func (users *siteUsers) validNumber(number uint32) bool {
	return siteNumber(number) && number != users.web.uid
}

// folderKey is a folder as the names of the users take it.
func folderKey(folder string) string { return folder }

// systemAccounts are the accounts of the system that say that they are of a site of this Turbo.
func (users *siteUsers) systemAccounts() (found []listedAccount) {
	accounts, _ := os.ReadFile("/etc/passwd")
	for line := range strings.Lines(string(accounts)) {
		fields := strings.Split(strings.TrimSuffix(line, "\n"), ":")
		if len(fields) != 7 {
			continue
		}
		site, isSite := strings.CutPrefix(fields[4], siteUserComment)
		id, err := strconv.ParseUint(fields[2], 10, 32)
		if isSite && fields[5] == users.home(site) && err == nil {
			found = append(found, listedAccount{site: site, account: siteUser{Name: fields[0], ID: uint32(id)}})
		}
	}
	return found
}

// newAccount is the user of a site that has none, whose account makeAccount makes: it has its number first, and the list
// has it before the system does.
func (users *siteUsers) newAccount(_ string, name string) (siteUser, error) {
	number, err := users.freeNumber()
	return siteUser{Name: name, ID: number}, err
}

// freeNumber is the first number that no user of the list and no account of the system has. Callers hold accounts.
func (users *siteUsers) freeNumber() (uint32, error) {
	taken := map[uint32]bool{users.web.uid: true, users.web.gid: true}
	users.mutex.Lock()
	for _, account := range users.list.Users {
		taken[account.ID] = true
	}
	users.mutex.Unlock()
	if users.sites != nil { // Not looked at for each site when many of them get their users
		if dir := users.sites(); dir != users.foldersOf || time.Now().After(users.foldersUntil) {
			users.folders, users.foldersOf, users.foldersUntil = numbersOfFolders(dir), dir, time.Now().Add(10*time.Second)
		}
	}
	for number := users.first; number <= users.last; number++ {
		if taken[number] || users.folders[number] || users.ofSystem[number] {
			continue
		}
		if !numberTaken("passwd", number) && !numberTaken("group", number) {
			return number, nil
		}
		users.ofSystem[number] = true
	}
	return 0, errors.New("there is no free number for the user of the site")
}

// numberTaken says whether an account ("passwd") or a group ("group") of the system has a number. Those that aren't in
// the files of /etc, as the ones of LDAP, are only known by getent.
func numberTaken(database string, number uint32) bool {
	text := strconv.FormatUint(uint64(number), 10)
	_, err := user.LookupId(text)
	if database == "group" {
		_, err = user.LookupGroupId(text)
	}
	if err == nil {
		return true
	}
	tool, err := systemTool("getent")
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second) // Of a server that may not answer
	defer cancel()
	command := exec.CommandContext(ctx, tool, database, text) // #nosec G204 -- a program of the system, with a number
	command.Env = []string{"LC_ALL=C"}
	return command.Run() == nil
}

// numbersOfFolders are those of the owner and the group of each @ of the sites directory dir, of its domains and of
// their subdomains. With the list of the users lost, as in a container without a volume for its data, an @ still opens
// to the number that its site had, until the site is given another: no site gets a number that opens the @ of one.
func numbersOfFolders(dir string) map[uint32]bool {
	numbers := map[uint32]bool{}
	var look func(folder string, depth int)
	look = func(folder string, depth int) {
		entries, _ := os.ReadDir(folder)
		for _, entry := range entries {
			path := folder + entry.Name()
			switch {
			case strings.HasPrefix(entry.Name(), publicDirName): // Also what an interrupted upload left
				if info, err := os.Stat(path); err == nil { // Also one deployed through a link
					if status, ok := sysStat(info); ok {
						numbers[status.Uid], numbers[status.Gid] = true, true
					}
				}
			case depth > 0 && (entry.IsDir() || entry.Type()&fs.ModeSymlink != 0):
				look(path+"/", depth-1)
			}
		}
	}
	if dir != "" {
		look(dir, 2)
	}
	return numbers
}

// makeAccount has the account and the home folder of a user of the list as they should be. Callers hold accounts.
func (users *siteUsers) makeAccount(site string, entry *siteUser) error {
	number := strconv.FormatUint(uint64(entry.ID), 10)
	existing, err := user.LookupId(number)
	switch {
	case err == nil && existing.HomeDir == users.home(site):
		if existing.Username != entry.Name { // Renamed out of Turbo
			entry.Name = existing.Username
			if err := users.set(site, *entry); err != nil {
				return err
			}
		}
	case err == nil:
		return errors.New("the number of the user of the site, " + number + ", is that of the account " + existing.Username + ", which Turbo didn't make")
	case users.onlyNumbers != "":
	default:
		if other, err := user.Lookup(entry.Name); err == nil {
			return errors.New("the account " + entry.Name + " has the number " + other.Uid + ", and not " + number + ", which is that of the user of the site")
		}
		if _, err := user.LookupGroup(entry.Name); err != nil {
			if err := runSystemTool("", "groupadd", "--system", "--gid", number, entry.Name); err != nil {
				return err
			}
		}
		if err := runSystemTool("", "useradd", "--system", "--uid", number, "--gid", number, "--no-create-home", "--no-log-init",
			"--home-dir", users.home(site), "--shell", noLoginShell(), "--comment", siteUserComment+site, entry.Name); err != nil {
			return err
		}
	}
	home := users.defaultName(site)
	if err := users.inside.Mkdir(home, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	folder, err := users.inside.OpenRoot(home)
	if err != nil {
		return err
	}
	defer folder.Close()
	info, err := folder.Stat(".")
	if status, ok := sysStat(info); err != nil || ok && status.Uid == entry.ID {
		return err
	}
	// Just made, or of the number that the user had before the list was lost
	changeOwner(folder, entry.systemUser(), func(uint32) bool { return true }, nil, nil)
	return folder.Lchown(".", int(entry.ID), int(entry.ID))
}

// nameInSystem says whether an account or a group of the system has a name.
func nameInSystem(name string) bool {
	_, errUser := user.Lookup(name)
	_, errGroup := user.LookupGroup(name)
	return errUser == nil || errGroup == nil
}

// renameAccount gives another name to an account and its group, if the system has them.
func renameAccount(from string, to string) error {
	if _, err := user.Lookup(from); err != nil {
		return nil
	}
	if err := runSystemTool("", "usermod", "--login", to, from); err != nil {
		return err
	}
	if err := runSystemTool("", "groupmod", "--new-name", to, from); err != nil {
		_ = runSystemTool("", "usermod", "--login", from, to)
		return err
	}
	return nil
}

// renamed does nothing: a script gets the name of its user from the system, which has the new one.
func (users *siteUsers) renamed(string, siteUser) {}

// hasPassword says whether an account can be used with a password. The system keeps it, and someone may have changed it
// there.
func hasPassword(account siteUser) bool {
	kept, _ := os.ReadFile("/etc/shadow")
	_, hash, found := strings.Cut("\n"+string(kept), "\n"+account.Name+":")
	return found && strings.HasPrefix(hash, "$")
}

// changePassword gives an account a password, and a shell with which it can be used; "" takes both away.
func (users *siteUsers) changePassword(_ string, account siteUser, password string) error {
	if _, err := user.Lookup(account.Name); err != nil {
		return errors.New("this user has no account in the system")
	}
	if password == "" {
		return runSystemTool("", "usermod", "--password", "!", "--shell", noLoginShell(), account.Name)
	}
	shell := "/bin/sh"
	if _, err := os.Stat("/bin/bash"); err == nil {
		shell = "/bin/bash"
	}
	if err := runSystemTool(account.Name+":"+password+"\n", "chpasswd"); err != nil {
		return refusedPassword(account, err)
	}
	return runSystemTool("", "usermod", "--shell", shell, account.Name)
}

// turbos says which numbers are of users that Turbo made, for the owners of files: those of the list, and those of its
// range without an account, that a lost list had. The answers are for one operation.
func (users *siteUsers) turbos() func(uint32) bool {
	known := map[uint32]bool{0: false, users.web.uid: false, math.MaxUint32: false}
	users.mutex.Lock()
	for _, account := range users.list.Users {
		known[account.ID] = true
	}
	users.mutex.Unlock()
	return func(number uint32) bool {
		is, found := known[number]
		if !found {
			is = number >= users.first && number <= users.last && !numberTaken("passwd", number)
			known[number] = is
		}
		return is
	}
}

// runSystemTool runs a program of the system that manages accounts, with input.
func runSystemTool(input string, name string, arguments ...string) error {
	tool, err := systemTool(name)
	if err != nil {
		return errors.New("there is no " + name + " in the system")
	}
	command := exec.Command(tool, arguments...) // #nosec G204 -- programs of the system; the names and the folders are checked (siteUserName, validSiteFolder)
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	command.Stdin = strings.NewReader(input)
	if output, err := command.CombinedOutput(); err != nil {
		return errors.New(name + ": " + err.Error() + ": " + strings.Join(strings.Fields(string(output)), " "))
	}
	return nil
}

// ---------------------------------------------------------------- With the account of a site

// siteAccountTask does something that only concerns the user of a site, with its own account, so that it can't reach
// anything else: the root process starts this program for it (accountTask). It returns its exit code.
func siteAccountTask(arguments []string) int {
	numberIn := func(argument string) int {
		if number, err := strconv.ParseUint(argument, 10, 32); err == nil && siteNumber(uint32(number)) {
			return int(number)
		}
		return 0
	}
	if own := os.Geteuid(); len(arguments) == 3 && own == os.Getuid() {
		task, number, with := arguments[0], numberIn(arguments[1]), arguments[2]
		switch free := numberIn(with); {
		case task == "end" && own == 0 && number != 0 && free != 0:
			return endAll(number, free)
		case (task == "clean" || task == "empty") && own != 0 && own == number:
			limit := time.Now().Add(-temporariesAge)
			if task == "empty" {
				limit = time.Now().Add(time.Hour)
			}
			if inside, err := os.OpenRoot(with); err == nil { // Its home folder. With the account of the site: no more than it can do
				cleanHome(inside, limit)
				_ = inside.Close()
			}
			return 0
		}
	}
	slog.Error("The argument " + siteAccountArgument + " is only for Turbo itself")
	return 1
}

// endAll ends everything that the user with a number runs, also what left its group, and not this process. A program can
// end those whose real or saved number is its real or effective one: this one has that of the user only as the effective
// one, and the others are free, so that nothing of what it ends can end it.
func endAll(number int, free int) int {
	if err := syscall.Setresuid(free, number, free); err != nil {
		fmt.Fprintln(os.Stderr, "what the user runs can't be ended:", err)
		return 1
	}
	for range 3 {
		if err := syscall.Kill(-1, syscall.SIGKILL); err != nil { // Nothing is left
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return 0
}
