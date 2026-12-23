package sandboxd

import (
	"context"
	"net/http"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
)

// emulatorActivity runs one emulator command as the HTTP services run a
// request: attributed to the current observation window and under the activity
// exclusion, so a level switch never lands in the middle of a command.
func (s *Server) emulatorActivity(ctx context.Context, run func(context.Context) error) error {
	observed, finish := s.observeRequest(ctx)
	defer finish()
	if err := s.evidenceError(); err != nil {
		return err
	}
	s.activityMu.RLock()
	defer s.activityMu.RUnlock()
	s.active.Add(1)
	defer s.active.Add(-1)
	if err := run(observed); err != nil {
		return err
	}
	return s.evidenceError()
}

// startEmulator starts one protocol emulator. Its encryption is entirely the
// shared layer's; the emulator is given only what it needs to record evidence.
func (s *Server) startEmulator(service environment.Service) error {
	kind, definition, err := s.blueprint.EmulatorDefinition(containerEnvironment, service)
	if err != nil {
		return err
	}
	start, err := kind.Start(service.Options)
	if err != nil {
		return err
	}
	runtime := &emulators.Runtime{Service: service.ID, Protocol: kind.Protocol, Start: start, Layer: s.transport, Activity: s.emulatorActivity, Recorder: s.recorder, MaxBlobBytes: s.blueprint.Limits.MaxBlobBytes}
	if kind.HTTP != nil {
		// Served by hostname on the shared HTTPS front door, at the service's
		// level. Its own address serves the same protocol without TLS.
		handler, err := kind.HTTP(definition, runtime)
		if err != nil {
			return err
		}
		// The handler is not wrapped as tracked activity: each command already
		// runs inside the activity exclusion through the runtime, a second
		// shared hold would deadlock against a waiting level switch, and a
		// long-lived stream must not hold a switch back.
		s.registerHostRoutes(service.ID, service.Hostnames, handler)
		for _, hostname := range service.Hostnames {
			s.setHostProtocol(hostname, kind.Protocol)
		}
		return s.servePlain(service.Listen, handler, service.ID, kind.Protocol == "grpc")
	}
	handler, err := kind.Stream(definition, runtime)
	if err != nil {
		return err
	}
	var alpn []string
	if kind.ALPN != nil {
		alpn = kind.ALPN(definition)
	}
	server, err := emulators.Listen(service.Listen, runtime, handler, alpn...)
	if err != nil {
		return err
	}
	s.emulators = append(s.emulators, server)
	// The hostname participates in closed DNS; ordinary HTTP requests to it
	// have no route.
	s.registerHostRoutes(service.ID, service.Hostnames, http.NotFoundHandler())
	return nil
}
