// pqc-target is a small application whose TLS policy is chosen by one launch
// setting and applied to its HTTPS listener, its gRPC listener and every
// client library it uses. Interceptor's PQC qualification runs it at each
// policy and compares what it observes with what that policy must produce.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
)

const (
	httpsAddress = "127.0.0.1:8443"
	grpcAddress  = "127.0.0.1:9443"
	// checkTimeout bounds one dependency round trip, connecting included.
	checkTimeout = 20 * time.Second
)

// clients lists every dependency by the ID the environment gives its service.
// Only "plain" is reached without TLS.
var clients = map[string]func(settings, *link) (client, error){
	"api":      openHTTP("https"),
	"plain":    openHTTP("http"),
	"raw":      openRaw,
	"grpc":     openGRPC,
	"mysql":    openMySQL,
	"ldap":     openLDAP,
	"kafka":    openKafka,
	"redis":    openRedis,
	"mongodb":  openMongoDB,
	"database": openPostgreSQL,
}

// dependencies returns the dependencies that have an address configured.
func dependencies(applied *policy) map[string]*dependency {
	result := map[string]*dependency{}
	for id, open := range clients {
		configured := settings(id)
		if configured.address() == "" {
			continue
		}
		entry := &dependency{settings: configured, open: open}
		if id != "plain" {
			entry.config, entry.fallback, entry.requireEncryption = applied.client, applied.fallback, applied.requireEncryption
		}
		result[id] = entry
	}
	return result
}

func writeJSON(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(body)
}

// routes is the application's HTTP interface.
func routes(applied *policy, configured map[string]*dependency) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(writer http.ResponseWriter, _ *http.Request) {
		writeJSON(writer, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /status", func(writer http.ResponseWriter, _ *http.Request) {
		writeJSON(writer, http.StatusOK, map[string]string{"policy": applied.name})
	})
	mux.HandleFunc("POST /check/{dependency}", func(writer http.ResponseWriter, request *http.Request) {
		id := request.PathValue("dependency")
		target, known := configured[id]
		if !known {
			ids := make([]string, 0, len(configured))
			for candidate := range configured {
				ids = append(ids, candidate)
			}
			slices.Sort(ids)
			writeJSON(writer, http.StatusNotFound, map[string]any{"dependency": id, "ok": false,
				"error": fmt.Sprintf("dependency %q is not configured (set PQC_%s_ADDRESS); configured: %s", id, strings.ToUpper(id), strings.Join(ids, ", "))})
			return
		}
		ctx, cancel := context.WithTimeout(request.Context(), checkTimeout)
		defer cancel()
		result, attempts, err := target.check(ctx)
		if err != nil {
			writeJSON(writer, http.StatusBadGateway, map[string]any{"dependency": id, "ok": false, "error": err.Error(), "attempts": attempts})
			return
		}
		writeJSON(writer, http.StatusOK, map[string]any{"dependency": id, "ok": true, "result": result, "attempts": attempts})
	})
	return mux
}

// loadPolicy reads the policy, the roots and the listeners' identity from the
// environment.
func loadPolicy() (*policy, error) {
	bundle, err := os.ReadFile(os.Getenv("PQC_CA_BUNDLE"))
	if err != nil {
		return nil, fmt.Errorf("read PQC_CA_BUNDLE: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(bundle) {
		return nil, fmt.Errorf("PQC_CA_BUNDLE %s holds no PEM certificate", os.Getenv("PQC_CA_BUNDLE"))
	}
	identity, err := tls.LoadX509KeyPair(os.Getenv("PQC_TLS_CERT"), os.Getenv("PQC_TLS_KEY"))
	if err != nil {
		return nil, fmt.Errorf("load the listener identity from PQC_TLS_CERT and PQC_TLS_KEY: %w", err)
	}
	return newPolicy(os.Getenv("PQC_POLICY"), roots, identity)
}

func run() error {
	applied, err := loadPolicy()
	if err != nil {
		return err
	}
	httpsListener, err := net.Listen("tcp", httpsAddress)
	if err != nil {
		return err
	}
	grpcListener, err := net.Listen("tcp", grpcAddress)
	if err != nil {
		return err
	}
	httpsServer := &http.Server{Handler: routes(applied, dependencies(applied)), TLSConfig: applied.server, ReadHeaderTimeout: 10 * time.Second}
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(applied.server)))
	grpc_health_v1.RegisterHealthServer(grpcServer, health.NewServer())

	failed := make(chan error, 2)
	go func() { failed <- httpsServer.ServeTLS(httpsListener, "", "") }()
	go func() { failed <- grpcServer.Serve(grpcListener) }()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-failed:
		return err
	case <-stop:
		return nil
	}
}

func main() {
	if err := run(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "pqc-target:", err)
		os.Exit(1)
	}
}
