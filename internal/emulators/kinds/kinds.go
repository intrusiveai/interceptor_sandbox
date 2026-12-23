// Package kinds lists every protocol emulator.
package kinds

import (
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/grpcfixture"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/kafka"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/ldap"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/mongodb"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/mysql"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/redis"
	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators/tlsendpoint"
)

var all = map[string]emulators.Kind{}

func register(kind emulators.Kind) { all[kind.Name] = kind }

func init() {
	register(tlsendpoint.Kind)
	register(grpcfixture.Kind)
	register(kafka.Kind)
	register(ldap.Kind)
	register(mongodb.Kind)
	register(mysql.Kind)
	register(redis.Kind)
}

// ByName returns the emulator for a Blueprint service kind.
func ByName(name string) (emulators.Kind, bool) {
	kind, known := all[name]
	return kind, known
}
