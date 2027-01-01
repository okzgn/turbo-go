//go:build linux || windows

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
// only one that knows which. Their list and their home folders are in the data folder, which only root can write. How
// their accounts are made is in a.turbo.main.root.users.linux.go and a.turbo.main.root.users.windows.go.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	usersFileName    = "users.json"
	usersFileVersion = 1
	lockFileName     = "turbo.lock"
	siteUserPrefix   = "tb-"         // Of every name, also of those given by hand: an account of the system never has it
	siteUserComment  = "Turbo site " // And the folder of its site: with the home folder, it tells whose an account is
	temporariesAge   = 30 * 24 * time.Hour
)

// siteUserName is a name that the panel may give to the account of a site.
var siteUserName = regexp.MustCompile(`^` + siteUserPrefix + `[a-z0-9][a-z0-9_-]{0,16}$`)

// siteUser is the account of a site in the list. ID is its number: that of its user and its group on Linux, and the last
// one of its SID on Windows.
type siteUser struct {
	Name   string `json:"name"`
	ID     uint32 `json:"id"`
	Unused bool   `json:"unused,omitempty"` // Of a subdomain that uses that of its site again: its number is no one else's
	// Password is, on Windows, the one that the panel gave the account, encrypted: without one, Turbo changes it at each
	// start.
	Password string `json:"password,omitempty"`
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
	data   string // The data folder, as in the names of the users
	inside *os.Root
	lock   *os.File // Held while the root process runs
	web    systemUser

	// accounts is held by who makes or changes an account, one at a time: only they change the users of the list. A
	// program of the system may take long, and what only reads the list doesn't wait for it.
	accounts sync.Mutex
	saving   sync.Mutex // Held to write the list
	mutex    sync.Mutex // Guards what follows, always for a moment
	list     usersList
	made     map[string]bool // Those whose account and home folder were looked at since the start

	siteUsersSystem
}

// listedAccount is an account of the system that Turbo made for a site.
type listedAccount struct {
	site    string
	account siteUser
}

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
		if !validSiteFolder(site) || account.Name == "" || !users.validNumber(account.ID) {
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
	for _, found := range users.systemAccounts() {
		if _, listed := users.list.Users[found.site]; listed || !validSiteFolder(found.site) || !users.validNumber(found.account.ID) {
			continue
		}
		users.list.Users[found.site], taken = found.account, true
		slog.Info("The user of a site, which wasn't in the list, is taken from the accounts of the system", "site", found.site, "user", found.account.Name)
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
// directory: the names that Turbo gives them, and nothing that means something else to the system or is Turbo's own.
func validSiteFolder(site string) bool {
	domain, subdomain, isSubdomain := strings.Cut(site, "/")
	valid := func(name string) bool {
		if name == "" || len(name) > 220 || name[0] == '.' || name[len(name)-1] == '.' {
			return false
		}
		for i := range len(name) {
			if c := name[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '#') {
				return false
			}
		}
		return true
	}
	return valid(domain) && !reservedSiteNames[domain] && (!isSubdomain || valid(subdomain) && !reservedSubdomainNames[subdomain])
}

// defaultName is the name of the user of a site until another one is given: of its site and of the data folder, so that
// two Turbos in a system have their own.
func (users *siteUsers) defaultName(site string) string {
	sum := sha256.Sum256([]byte(folderKey(users.data) + "\x00" + site))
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
		if name == "" {
			name = users.defaultName(site)
		}
		var err error
		if account, err = users.newAccount(site, name); err != nil {
			return siteUser{}, err
		}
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
		if users.named(name) || nameInSystem(name) {
			return errUserNameTaken
		}
	}
	account, err := users.own(site, name)
	if err != nil || account.Name == name {
		return err
	}
	if err := renameAccount(account.Name, name); err != nil {
		return err
	}
	account.Name = name
	if err := users.set(site, account); err != nil {
		return err
	}
	users.renamed(site, account)
	return nil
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

// setPassword gives the account of a site a password with which it can be used out of Turbo; "" takes it away.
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
	return users.changePassword(site, entry, password)
}

// takePassword takes away the password of the user of a site that no longer uses it: no one should sign in with it.
func (users *siteUsers) takePassword(site string) error {
	users.accounts.Lock()
	defer users.accounts.Unlock()
	account, listed := users.listed(site)
	if !listed || !hasPassword(account) {
		return nil
	}
	return users.changePassword(site, account, "")
}

// refusedPassword logs why the system refuses a password, and returns what the panel says.
func refusedPassword(account siteUser, err error) error {
	slog.Warn("The system refuses the password of the user of a site", "user", account.Name, "error", err)
	return errors.New("the system refuses this password")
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

// namesIn are the names of what an open folder has, as the system gives them.
func namesIn(folder *os.Root) ([]string, error) {
	listed, err := folder.Open(".")
	if err != nil {
		return nil, err
	}
	defer listed.Close()
	return listed.Readdirnames(-1)
}

// maxHomeDepth is how deep a home folder is cleaned: each level has a descriptor open.
const maxHomeDepth = 1000

// cleanHome deletes what a home folder has that wasn't changed since limit, but not the folder itself. No link in it
// leads out.
func cleanHome(inside *os.Root, limit time.Time) { cleanFolder(inside, limit, 1) }

func cleanFolder(folder *os.Root, limit time.Time, depth int) {
	names, _ := namesIn(folder)
	for _, name := range names {
		info, err := folder.Lstat(name)
		if err != nil {
			continue
		}
		old := info.ModTime().Before(limit)
		if info.IsDir() && depth < maxHomeDepth {
			if old && info.Mode().Perm()&0o700 != 0o700 {
				_ = folder.Chmod(name, 0o700) // #nosec G302 -- a folder: only its owner enters
			}
			if inside, err := folder.OpenRoot(name); err == nil {
				cleanFolder(inside, limit, depth+1)
				_ = inside.Close()
			}
		}
		if old {
			_ = folder.Remove(name) // A folder, only if nothing is left in it
		}
	}
}
