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

// The users of the sites: the root process gives each site a system user of its own, which runs its scripts, and is the
// only one that knows which. Their list and their home folders are in the data folder, which only root can write.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultDataFolder = "/var/lib/turbo"
	usersFileName     = "users.json"
	usersFileVersion  = 1
	lockFileName      = "turbo.lock"
	siteUserPrefix    = "tb-"         // Of every name, also of those given by hand: an account of the system never has it
	siteUserComment   = "Turbo site " // And the folder of its site: with the home folder, it tells whose an account is

	// The numbers that the users of the sites may have (accountNumbers)
	lowestSiteNumber, highestSiteNumber = 50000, 99999

	siteAccountArgument = "site-account" // Of this program, started with the account of a site (siteAccountTask)
	temporariesAge      = 30 * 24 * time.Hour
)

// siteUserName is a name that the panel may give to the account of a site.
var siteUserName = regexp.MustCompile(`^` + siteUserPrefix + `[a-z0-9][a-z0-9_-]{0,16}$`)

// siteUser is the account of a site in the list. Its group has the same number and the same name.
type siteUser struct {
	Name   string `json:"name"`
	ID     uint32 `json:"id"`
	Unused bool   `json:"unused,omitempty"` // Of a subdomain that uses that of its site again: its number is no one else's
}

func (account siteUser) systemUser() systemUser {
	return systemUser{name: account.Name, uid: account.ID, gid: account.ID}
}

// usersList is users.json. The keys of Users are the folders of the sites: "example.com", or "example.com/shop" for a
// subdomain with a user of its own. Those of Given are the @ whose permissions were set, with the folders that the user
// of its site can write (writableFolders).
type usersList struct {
	Version int                 `json:"v"`
	Users   map[string]siteUser `json:"users"`
	Given   map[string]string   `json:"given"`
}

// siteUsers has the list and what is needed to make its accounts.
type siteUsers struct {
	data        string // The data folder, as in the names of the users
	inside      *os.Root
	lock        *os.File // Held while the root process runs
	web         systemUser
	first, last uint32
	onlyNumbers string // Why the users don't have an account in the system; "" if they have it

	// accounts is held by who makes or changes an account, one at a time: only they change the users of the list. A
	// program of the system may take long, and what only reads the list doesn't wait for it.
	accounts sync.Mutex
	saving   sync.Mutex // Held to write the list
	mutex    sync.Mutex // Guards what follows, always for a moment
	list     usersList
	made     map[string]bool // Those whose account and home folder were looked at since the start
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
	if err := os.MkdirAll(data, 0o711); err != nil { // #nosec G301 -- the users of the sites go through it to their home folders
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

// read reads the list. One that can't be read as such is put aside, and the accounts say what they can of it.
func (users *siteUsers) read() error {
	content, err := users.inside.ReadFile(usersFileName)
	list := usersList{Version: usersFileVersion}
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(content, &list); err != nil {
			aside := usersFileName + "." + strconv.FormatInt(time.Now().Unix(), 10) + ".bad"
			if err := users.inside.Rename(usersFileName, aside); err != nil {
				return err
			}
			slog.Error("The list of the users of the sites can't be read: it is made again from the accounts of the system", "aside", users.data+"/"+aside, "error", err)
			list = usersList{Version: usersFileVersion}
		} else if list.Version > usersFileVersion {
			return errors.New(usersFileName + " is of a later version of Turbo")
		}
	}
	users.list = usersList{Version: usersFileVersion, Users: map[string]siteUser{}, Given: map[string]string{}}
	taken := false
	for site, account := range list.Users {
		if !validSiteFolder(site) || account.Name == "" || !siteNumber(account.ID) || account.ID == users.web.uid {
			slog.Warn("An entry of the list of users isn't valid: ignored", "site", site)
			continue
		}
		users.list.Users[site] = account
	}
	for public, writable := range list.Given {
		if _, err := os.Lstat(filepath.Dir(public)); err == nil {
			users.list.Given[public] = writable
		}
	}
	accounts, _ := os.ReadFile("/etc/passwd")
	for line := range strings.Lines(string(accounts)) {
		fields := strings.Split(strings.TrimSuffix(line, "\n"), ":")
		if len(fields) != 7 {
			continue
		}
		site, isSite := strings.CutPrefix(fields[4], siteUserComment)
		_, listed := users.list.Users[site]
		id, err := strconv.ParseUint(fields[2], 10, 32)
		if !isSite || !validSiteFolder(site) || listed || fields[5] != users.home(site) || err != nil || !siteNumber(uint32(id)) || uint32(id) == users.web.uid {
			continue
		}
		users.list.Users[site], taken = siteUser{Name: fields[0], ID: uint32(id)}, true
		slog.Info("The user of a site, which wasn't in the list, is taken from the accounts of the system", "site", site, "user", fields[0])
	}
	if taken { // Now, and not with the next change: an account may be lost before
		if err := users.save(); err != nil {
			slog.Error("The list of the users of the sites can't be written", "error", err)
		}
	}
	return nil
}

// save writes the list whole, as it is now.
func (users *siteUsers) save() error {
	users.saving.Lock()
	defer users.saving.Unlock()
	users.mutex.Lock()
	content, err := json.MarshalIndent(users.list, "", "  ")
	users.mutex.Unlock()
	if err != nil {
		return err
	}
	const temporary = usersFileName + ".new"
	file, err := users.inside.OpenFile(temporary, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(append(content, '\n'))
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = users.inside.Rename(temporary, usersFileName)
	}
	return err
}

// validSiteFolder says whether site can be the folder of a site or of a subdomain, "example.com/shop", in the sites
// directory: the names that Turbo gives them, and nothing that means something else to the system.
func validSiteFolder(site string) bool {
	domain, subdomain, isSubdomain := strings.Cut(site, "/")
	valid := func(name string) bool {
		if name == "" || len(name) > 220 || name[0] == '.' {
			return false
		}
		for i := range len(name) {
			if c := name[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '#') {
				return false
			}
		}
		return true
	}
	return valid(domain) && (!isSubdomain || valid(subdomain))
}

// defaultName is the name of the user of a site until another one is given: of its site and of the data folder, so that
// two Turbos in a system have their own.
func (users *siteUsers) defaultName(site string) string {
	sum := sha256.Sum256([]byte(users.data + "\x00" + site))
	return siteUserPrefix + hex.EncodeToString(sum[:8])
}

// home is the home folder of the user of a site. It keeps its name when the user is renamed.
func (users *siteUsers) home(site string) string { return users.data + "/" + users.defaultName(site) }

// listed is the user of a site in the list.
func (users *siteUsers) listed(site string) (account siteUser, listed bool) {
	users.mutex.Lock()
	defer users.mutex.Unlock()
	account, listed = users.list.Users[site]
	return account, listed
}

// all are the users whose accounts are there, by site.
func (users *siteUsers) all() map[string]siteUser {
	users.mutex.Lock()
	defer users.mutex.Unlock()
	there := map[string]siteUser{}
	for site, account := range users.list.Users {
		if users.made[site] {
			there[site] = account
		}
	}
	return there
}

// set changes the user of a site in the list and saves it. Callers hold accounts.
func (users *siteUsers) set(site string, account siteUser) error {
	users.mutex.Lock()
	before, listed := users.list.Users[site]
	users.list.Users[site] = account
	users.mutex.Unlock()
	err := users.save()
	if err != nil {
		users.mutex.Lock()
		if delete(users.list.Users, site); listed {
			users.list.Users[site] = before
		}
		users.mutex.Unlock()
		return errors.New("the list of users can't be written: " + err.Error())
	}
	return nil
}

// siteOf is the site whose user runs the scripts of site: itself, or that of a subdomain without a user of its own.
func (users *siteUsers) siteOf(site string, dir string) string {
	if account, listed := users.listed(site); listed && !account.Unused {
		return site
	}
	parent, _, isSubdomain := strings.Cut(site, "/")
	if !isSubdomain {
		return site
	}
	if _, listed := users.listed(parent); !listed { // Listed, also without its @, which an upload may be replacing
		if info, err := os.Stat(dir + parent + "/" + publicDirName); err != nil || !info.IsDir() {
			return site // Without a site above
		}
	}
	return parent
}

// of is the user of a site of the sites directory dir, made if it has none, and the site that it is of.
func (users *siteUsers) of(site string, dir string) (account siteUser, owner string, err error) {
	owner = users.siteOf(site, dir)
	if account, ready := users.ready(owner); ready {
		return account, owner, nil
	}
	users.accounts.Lock()
	defer users.accounts.Unlock()
	owner = users.siteOf(site, dir) // It may have changed meanwhile
	account, err = users.own(owner, "")
	return account, owner, err
}

// ready is the user of a site whose account is there.
func (users *siteUsers) ready(site string) (account siteUser, ready bool) {
	users.mutex.Lock()
	defer users.mutex.Unlock()
	account, ready = users.list.Users[site]
	return account, ready && !account.Unused && users.made[site]
}

// own is the user of a site, its own, made with a name ("", the default one) if it has none. Callers hold accounts.
func (users *siteUsers) own(site string, name string) (siteUser, error) {
	if account, ready := users.ready(site); ready {
		return account, nil
	}
	account, listed := users.listed(site)
	if !listed {
		number, err := users.freeNumber()
		if err != nil {
			return siteUser{}, err
		}
		if name == "" {
			name = users.defaultName(site)
		}
		account = siteUser{Name: name, ID: number}
	}
	if !listed || account.Unused { // Unused, of a subdomain whose site has gone since, or that gets its own again
		account.Unused = false
		if err := users.set(site, account); err != nil {
			return siteUser{}, err
		}
	}
	if err := users.makeAccount(site, &account); err != nil {
		return siteUser{}, err
	}
	users.mutex.Lock()
	users.made[site] = true
	users.mutex.Unlock()
	return account, nil
}

// freeNumber is the first number that no user of the list and no account of the system has. Callers hold accounts.
func (users *siteUsers) freeNumber() (uint32, error) {
	taken := map[uint32]bool{users.web.uid: true, users.web.gid: true}
	users.mutex.Lock()
	for _, account := range users.list.Users {
		taken[account.ID] = true
	}
	users.mutex.Unlock()
	for number := users.first; number <= users.last; number++ {
		text := strconv.FormatUint(uint64(number), 10)
		if taken[number] {
			continue
		}
		if _, err := user.LookupId(text); err == nil {
			continue
		}
		if _, err := user.LookupGroupId(text); err == nil {
			continue
		}
		return number, nil
	}
	return 0, errors.New("there is no free number for the user of the site")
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

// rename gives the user of a site another name; "" is the default one. A subdomain that uses that of its site gets one
// of its own and, with "", uses its site's again.
func (users *siteUsers) rename(site string, dir string, name string) error {
	if name != "" && !siteUserName.MatchString(name) {
		return errors.New("invalid user name")
	}
	users.accounts.Lock()
	defer users.accounts.Unlock()
	account, listed := users.listed(site)
	if name == "" {
		if _, _, isSubdomain := strings.Cut(site, "/"); isSubdomain {
			if !listed || account.Unused {
				return nil
			}
			account.Unused = true
			if err := users.set(site, account); err != nil || users.siteOf(site, dir) != site {
				return err
			}
			account.Unused = false // There is no site above whose user it could use
		}
		name = users.defaultName(site)
	}
	if !listed || account.Name != name {
		_, errUser := user.Lookup(name)
		_, errGroup := user.LookupGroup(name)
		if errUser == nil || errGroup == nil || users.named(name) {
			return errUserNameTaken
		}
	}
	account, err := users.own(site, name)
	if err != nil || account.Name == name {
		return err
	}
	if _, err := user.Lookup(account.Name); err == nil {
		if err := runSystemTool("", "usermod", "--login", name, account.Name); err != nil {
			return err
		}
		if err := runSystemTool("", "groupmod", "--new-name", name, account.Name); err != nil {
			_ = runSystemTool("", "usermod", "--login", account.Name, name)
			return err
		}
	}
	account.Name = name
	return users.set(site, account)
}

// named says whether a user of the list has a name.
func (users *siteUsers) named(name string) bool {
	users.mutex.Lock()
	defer users.mutex.Unlock()
	for _, account := range users.list.Users {
		if account.Name == name {
			return true
		}
	}
	return false
}

var errUserNameTaken = errors.New("user name taken")

// setPassword gives the account of a site a password, and a shell with which it can be used; "" takes both away.
func (users *siteUsers) setPassword(site string, dir string, password string) error {
	if password != "" && (len(password) < 12 || len(password) > 64 || !textAllowed(password, false)) {
		return errors.New("the password must have 12 to 64 bytes, without control characters")
	}
	users.accounts.Lock()
	defer users.accounts.Unlock()
	if users.siteOf(site, dir) != site {
		return errors.New("this subdomain uses the user of its site")
	}
	entry, err := users.own(site, "")
	if err != nil {
		return err
	}
	if _, err := user.Lookup(entry.Name); err != nil {
		return errors.New("this user has no account in the system")
	}
	if password == "" {
		return runSystemTool("", "usermod", "--password", "!", "--shell", noLoginShell(), entry.Name)
	}
	shell := "/bin/sh"
	if _, err := os.Stat("/bin/bash"); err == nil {
		shell = "/bin/bash"
	}
	if err := runSystemTool(entry.Name+":"+password+"\n", "chpasswd"); err != nil {
		slog.Warn("The system refuses the password of the user of a site", "user", entry.Name, "error", err)
		return errors.New("the system refuses this password")
	}
	return runSystemTool("", "usermod", "--shell", shell, entry.Name)
}

// given is what the user of a site can write in public, an @, if its permissions were set (known).
func (users *siteUsers) given(public string) (writable string, known bool) {
	users.mutex.Lock()
	defer users.mutex.Unlock()
	writable, known = users.list.Given[public]
	return writable, known
}

func (users *siteUsers) setGiven(public string, writable string) error {
	users.mutex.Lock()
	before, known := users.list.Given[public]
	users.list.Given[public] = writable
	users.mutex.Unlock()
	if known && before == writable {
		return nil
	}
	return users.save()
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
			is = number >= users.first && number <= users.last
			if is {
				_, err := user.LookupId(strconv.FormatUint(uint64(number), 10))
				is = err != nil
			}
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
// anything else: the root process starts this program with it. It returns its exit code.
func siteAccountTask(arguments []string) int {
	own := os.Geteuid()
	if len(arguments) != 3 || arguments[1] != strconv.Itoa(own) || own != os.Getuid() || !siteNumber(uint32(own)) { // #nosec G115 -- the number of a user
		slog.Error("The argument " + siteAccountArgument + " is only for Turbo itself")
		return 1
	}
	task, home := arguments[0], arguments[2]
	switch task {
	case "end": // Everything that the user runs, also what left its group. Not this process.
		for range 3 {
			if err := syscall.Kill(-1, syscall.SIGKILL); err != nil { // Nothing is left
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	case "clean":
		cleanHome(home, time.Now().Add(-temporariesAge))
	case "empty":
		cleanHome(home, time.Now().Add(time.Hour))
	default:
		return 1
	}
	return 0
}

// cleanHome deletes what a home folder has that wasn't changed since limit, but not the folder itself.
func cleanHome(home string, limit time.Time) {
	inside, err := os.OpenRoot(home)
	if err != nil {
		return
	}
	defer inside.Close()
	var folders []string // Those as old, the ones inside others after them
	_ = fs.WalkDir(inside.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if path == "." || err != nil {
			return nil
		}
		info, err := inside.Lstat(path)
		if err != nil || !info.ModTime().Before(limit) {
			return nil
		}
		if !info.IsDir() {
			_ = inside.Remove(path)
			return nil
		}
		if info.Mode().Perm()&0o700 != 0o700 {
			_ = inside.Chmod(path, 0o700) // #nosec G302 -- a folder: only its owner enters
		}
		folders = append(folders, path)
		return nil
	})
	for i := len(folders) - 1; i >= 0; i-- {
		_ = inside.Remove(folders[i]) // Only if nothing is left in it
	}
}
