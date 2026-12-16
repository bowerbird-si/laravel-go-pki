package pki_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-pki"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(pki.Version != "")
	// Output: true
}
