// An ACME authority to try the automatic certificates by hand, for an hour. Its address goes in TURBO_ACME_CA:
//
//	fakeca <TURBO_HTTP_ADDR> <TURBO_HTTPS_ADDR> <file for its address> [names that it refuses...]
package main

import (
	"fmt"
	"os"
	"time"

	"turbo/internal/testtools/fakeacme"
)

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "Usage: fakeca <TURBO_HTTP_ADDR> <TURBO_HTTPS_ADDR> <file for its address> [names that it refuses...]")
		os.Exit(2)
	}
	ca := fakeacme.New()
	ca.HTTPAddr, ca.TLSAddr = os.Args[1], os.Args[2]
	for _, name := range os.Args[4:] {
		ca.Refused[name] = true
	}
	if err := os.WriteFile(os.Args[3], []byte(ca.URL), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(ca.URL)
	time.Sleep(time.Hour)
}
