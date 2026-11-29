// Package pro is the optional module boundary. The free binary does not import it.
// License checks, signed audit export, velocity breakers, and CI gates belong here
// and may only tighten a core decision through core/spi.
package pro

import "github.com/nileshmishra/flightgate/core/spi"

// Extensions returns the Pro hooks to register. None ship in the free scaffold.
func Extensions() []spi.Extension { return nil }
