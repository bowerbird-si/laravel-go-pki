package laravelpki_test

import (
	"fmt"

	laravel "go.laravel.com"

	"github.com/bowerbird-si/laravel-go-pki/laravelpki"
)

func ExampleNew() {
	pkg := laravelpki.New(func(cfg *laravelpki.Config) {
		cfg.HardenedPolicy = true
		cfg.MaxPathLength = 3
	})
	var _ laravel.Package = pkg
	fmt.Println(pkg != nil)
	// Output: true
}
