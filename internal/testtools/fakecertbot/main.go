// Simulated certbot. With FAKE_CERTBOT_MODE=ok it generates a self-signed certificate where certbot would leave it;
// without a mode it fails. These variables change it:
//
//	FAKE_CERTBOT_MODE=broken|silent|refused  fails to run, fails without a word, or as when the authority refuses
//	FAKE_CERTBOT_LOG=<file>                  logs each invocation
//	FAKE_CERTBOT_ENV_LOG=<file>              logs its environment
//	FAKE_CERTBOT_DELAY=<ms>                  takes that long to issue the certificate
//	FAKE_CERTBOT_ACCOUNTS=<file>             uses the ACME account of its config folder, or makes one, as Certbot
//	                                         does, and logs which ("new <id>" or "existing <id>")
//	FAKE_CERTBOT_REFUSE_ACCOUNT=<id>         with the previous one: that account is refused, as a deactivated one
//	FAKE_CERTBOT_HOLD=<ms>                   leaves a child that keeps its output open that long, as a hook may
//	FAKE_CERTBOT_DATES=<age>,<left>          the validity of the certificate ("1h,144h"), instead of 1h and 90 days
//	FAKE_CERTBOT_HOOK=<file>[,version]       runs a hook that doesn't end (beat) and waits for it before it issues
//	                                         the certificate, or before it says its version
//	FAKE_CERTBOT_LEAVES=<file>               leaves a hook running when it ends well
//	FAKE_CERTBOT_SCRIPT=1                    is a script that starts Certbot with its output, and waits for it
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// acmeServer is the folder of Let's Encrypt's server in Certbot's accounts folder.
const acmeServer = "acme-v02.api.letsencrypt.org"

func main() {
	if ms, err := time.ParseDuration(os.Getenv("FAKE_CERTBOT_CHILD") + "ms"); err == nil { // The child of FAKE_CERTBOT_HOLD
		time.Sleep(ms)
		return
	}
	if file := os.Getenv("FAKE_CERTBOT_BEAT"); file != "" { // The one of FAKE_CERTBOT_HOOK or FAKE_CERTBOT_LEAVES
		beat(file)
		return
	}
	if os.Getenv("FAKE_CERTBOT_SCRIPT") != "" {
		certbot := exec.Command(os.Args[0], os.Args[1:]...)
		certbot.Env = append(os.Environ(), "FAKE_CERTBOT_SCRIPT=")
		certbot.Stdout, certbot.Stderr = os.Stdout, os.Stderr
		if certbot.Run() != nil {
			os.Exit(1)
		}
		return
	}
	hook, atVersion := strings.CutSuffix(os.Getenv("FAKE_CERTBOT_HOOK"), ",version")
	if lp := os.Getenv("FAKE_CERTBOT_LOG"); lp != "" {
		f, _ := os.OpenFile(lp, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		fmt.Fprintf(f, "%q\n", os.Args[1:])
		f.Close()
	}
	if lp := os.Getenv("FAKE_CERTBOT_ENV_LOG"); lp != "" {
		f, _ := os.OpenFile(lp, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		fmt.Fprintln(f, strings.Join(os.Environ(), "\n"))
		f.Close()
	}
	args := os.Args[1:]
	mode := os.Getenv("FAKE_CERTBOT_MODE")
	if len(args) > 0 && args[0] == "--version" {
		if mode == "broken" { // Installed, but it can't run, as snap's where its confinement isn't allowed
			fmt.Println("Simulated failure: snap-confine has elevated permissions and is not confined but should be.")
			os.Exit(46)
		}
		if atVersion {
			beating(hook).Wait()
		}
		fmt.Println("certbot 9.9.9 (simulated)")
		return
	}
	var domains []string // The first one names the lineage, as in Certbot
	var cfgDir string
	for i := 0; i < len(args)-1; i++ {
		switch args[i] {
		case "-d":
			domains = append(domains, args[i+1])
		case "--config-dir":
			cfgDir = args[i+1]
		}
	}
	if delay, err := time.ParseDuration(os.Getenv("FAKE_CERTBOT_DELAY") + "ms"); err == nil {
		time.Sleep(delay)
	}
	if hook != "" && !atVersion {
		beating(hook).Wait()
	}
	switch mode {
	case "ok":
	case "silent":
		os.Exit(1)
	case "refused":
		fmt.Print("Saving debug log to /tmp/letsencrypt.log\nRequesting a certificate for ", strings.Join(domains, " and "), "\n\n",
			"Certbot failed to authenticate some domains (authenticator: webroot). The Certificate Authority reported these problems:\n",
			"  Domain: ", strings.Join(domains, " "), "\n  Type:   unauthorized\n  Detail: 192.0.2.1: Invalid response: 404\n\nSome challenges have failed.\n")
		os.Exit(1)
	default:
		fmt.Println("Simulated failure: Requested domain is not a FQDN")
		os.Exit(1)
	}
	if len(domains) == 0 {
		fmt.Println("Simulated failure: no -d")
		os.Exit(1)
	}
	if accountsLog := os.Getenv("FAKE_CERTBOT_ACCOUNTS"); accountsLog != "" {
		accounts := filepath.Join(cfgDir, "accounts", acmeServer, "directory")
		entry := "existing "
		existing, _ := os.ReadDir(accounts)
		if len(existing) == 0 {
			id := fmt.Sprintf("%x", time.Now().UnixNano())
			os.MkdirAll(filepath.Join(accounts, id), 0700)
			for _, name := range []string{"meta.json", "private_key.json", "regr.json"} {
				os.WriteFile(filepath.Join(accounts, id, name), []byte(`{"id":"`+id+`"}`), 0600)
			}
			existing, _ = os.ReadDir(accounts)
			entry = "new "
		}
		f, _ := os.OpenFile(accountsLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		fmt.Fprintln(f, entry+existing[0].Name())
		f.Close()
		if existing[0].Name() == os.Getenv("FAKE_CERTBOT_REFUSE_ACCOUNT") {
			fmt.Println("An unexpected error occurred:")
			fmt.Println(`The client lacks sufficient authorization :: Account is not valid, has status "deactivated"`)
			os.Exit(1)
		}
	}
	domain := domains[0]
	dir := filepath.Join(cfgDir, "archive", strings.ReplaceAll(domain, "*", "_"))
	os.MkdirAll(dir, 0700)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	age, left := time.Hour, 90*24*time.Hour
	if first, second, given := strings.Cut(os.Getenv("FAKE_CERTBOT_DATES"), ","); given {
		age, _ = time.ParseDuration(first)
		left, _ = time.ParseDuration(second)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     domains,
		NotBefore:    time.Now().Add(-age),
		NotAfter:     time.Now().Add(left),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	kb := x509.MarshalPKCS1PrivateKey(key)
	os.WriteFile(filepath.Join(dir, "fullchain1.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644)
	os.WriteFile(filepath.Join(dir, "privkey1.pem"), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: kb}), 0600)
	fmt.Println("Successfully received certificate (simulated).")
	if hold := os.Getenv("FAKE_CERTBOT_HOLD"); hold != "" {
		child := exec.Command(os.Args[0])
		child.Env = append(os.Environ(), "FAKE_CERTBOT_CHILD="+hold)
		child.Stdout = os.Stdout
		child.Start()
	}
	if file := os.Getenv("FAKE_CERTBOT_LEAVES"); file != "" {
		beating(file)
	}
}

// beating starts beat in another process, without Certbot's output, as Certbot runs its hooks.
func beating(file string) *exec.Cmd {
	child := exec.Command(os.Args[0])
	child.Env = append(os.Environ(), "FAKE_CERTBOT_BEAT="+file)
	child.Start()
	return child
}

// beat adds a byte to file every 50 ms, so that a test sees whether it is still running, until the test removes the
// file, or for 30 s.
func beat(file string) {
	os.WriteFile(file, []byte("."), 0600)
	for range 600 {
		time.Sleep(50 * time.Millisecond)
		f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			return
		}
		f.WriteString(".")
		f.Close()
	}
}
