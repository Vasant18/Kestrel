//go:build !linux

package sensor

import (
	"context"
	"errors"
)

// Run needs Linux.
func Run(context.Context, Options) error {
	return errors.New("watch needs Linux: the kernel sensor does not run on this system")
}
