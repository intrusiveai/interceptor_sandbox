package sandboxd

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/appimage"
	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
	"github.com/intrusive-ai/interceptor-sandbox/internal/recording"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

const applicationProtocol = "interceptor.application/v1"

type applicationInvocation struct {
	AttemptID     string
	PayloadDigest string
	TurnID        string
	Operation     string
	Method        string
	Path          string
	Headers       map[string]string
	Body          []byte
	MediaType     string
	IdentityToken string
	// PathParameters and Query fill an HTTP operation's declared request shape.
	PathParameters map[string]string
	Query          string
	// Level is the encryption level for an https interface and LevelSource the
	// operation that named it; empty when the listener's default applies.
	Level       tlsprofile.Level
	LevelSource string
}

type applicationResult struct {
	Code      int
	Headers   map[string]string
	Body      []byte
	MediaType string
	ExitCode  *int
	// Connection is the handshake of the connection an https interface was
	// called over, whether or not it completed.
	Connection *tlsprofile.Record
}

type applicationAdapter interface {
	Start() error
	WaitReady(context.Context) error
	Invoke(context.Context, applicationInvocation) (applicationResult, error)
	Handler() http.Handler
	Kind() string
}

func (s *Server) newApplicationAdapter() (applicationAdapter, error) {
	switch s.blueprint.Application.Interface.Adapter {
	case "http":
		return newHTTPApplicationAdapter(s)
	case "command":
		concurrency := s.blueprint.Application.Interface.Command.Concurrency
		if concurrency == 0 {
			concurrency = 1
		}
		return &commandApplicationAdapter{server: s, limit: make(chan struct{}, concurrency)}, nil
	case "stdio", "repl":
		return newStdioApplicationAdapter(s)
	case "external":
		return newProtocolApplicationAdapter(s, s.blueprint.Application.Launch.Command, nil)
	case "code":
		command, env, err := codeDriverCommand(s.blueprint.Application.Launch.Command, s.blueprint.Application.Interface.Code)
		if err != nil {
			return nil, err
		}
		env = append(env, "INTERCEPTOR_STATE_RESTORE="+strconv.FormatBool(s.metadata.ParentCheckpoint != ""), "INTERCEPTOR_STATE_MAX_BYTES="+strconv.FormatInt(s.blueprint.Limits.MaxBlobBytes, 10))
		return newProtocolApplicationAdapter(s, command, env)
	default:
		return nil, fmt.Errorf("unsupported application interface %q", s.blueprint.Application.Interface.Adapter)
	}
}

func (s *Server) operation(id string) (environment.ApplicationOperation, bool) {
	for _, operation := range s.blueprint.Application.Interface.Operations {
		if operation.ID == id {
			return operation, true
		}
	}
	return environment.ApplicationOperation{}, false
}

// routeOperation finds the operation with exactly this method and path. A path
// template is never matched this way: it is invoked by operation ID.
func (s *Server) routeOperation(method, path string) (environment.ApplicationOperation, bool) {
	for _, operation := range s.blueprint.Application.Interface.Operations {
		if strings.EqualFold(operation.Method, method) && operation.Path == path && len(operation.PathParameters()) == 0 {
			return operation, true
		}
	}
	return environment.ApplicationOperation{}, false
}

func (s *Server) adapterHandler(invoke func(context.Context, applicationInvocation) (applicationResult, error)) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if err := s.evidenceError(); err != nil {
			writeError(writer, 507, "evidence_storage_error", err.Error())
			return
		}
		if code := s.blueprint.Application.Interface.Code; code != nil && code.State != nil {
			ctx, cancel := context.WithTimeout(request.Context(), s.turnTimeout())
			defer cancel()
			if adapter, ok := s.adapter.(*protocolApplicationAdapter); ok {
				release, err := adapter.lockState(ctx)
				if err != nil {
					writeError(writer, http.StatusRequestTimeout, "application_busy", err.Error())
					return
				}
				defer release()
				ctx = context.WithValue(ctx, stateInvocationKey{}, adapter)
			}
			if err := lockContext(ctx, s.activityMu.TryRLock); err != nil {
				writeError(writer, http.StatusRequestTimeout, "application_busy", err.Error())
				return
			}
			defer s.activityMu.RUnlock()
			request = request.WithContext(ctx)
		}
		if request.Method != http.MethodPost || !strings.HasPrefix(request.URL.Path, "/operations/") {
			writeError(writer, http.StatusNotFound, "unsupported_operation", "use POST /operations/{operation-id}")
			return
		}
		operationID := strings.TrimPrefix(request.URL.Path, "/operations/")
		if operationID == "" || strings.Contains(operationID, "/") {
			writeError(writer, http.StatusNotFound, "unsupported_operation", "operation is not declared")
			return
		}
		if _, ok := s.operation(operationID); !ok {
			writeError(writer, http.StatusNotFound, "unsupported_operation", "operation is not declared")
			return
		}
		body, err := readBounded(request.Body, s.blueprint.Limits.MaxBlobBytes)
		if err != nil {
			writeError(writer, http.StatusBadRequest, "invalid_input", err.Error())
			return
		}
		if err := s.validateDeliveryInput(operationID, request.Header.Get("Content-Type"), body); err != nil {
			writeError(writer, http.StatusBadRequest, "invalid_delivery_input", err.Error())
			return
		}
		if !s.reserveTurn() {
			writeError(writer, http.StatusTooManyRequests, "turn_limit", "turn limit is exhausted")
			return
		}
		ctx, cancel := context.WithTimeout(request.Context(), s.turnTimeout())
		defer cancel()
		invocationID := fmt.Sprintf("request-%d", s.nextInvocation.Add(1))
		result, err := invoke(ctx, applicationInvocation{TurnID: invocationID, Operation: operationID, Body: body, MediaType: request.Header.Get("Content-Type")})
		if err != nil {
			s.recordDirectInvocation(invocationID, operationID, 0, nil, err)
			if evidenceErr := s.evidenceError(); evidenceErr != nil {
				writeError(writer, 507, "evidence_storage_error", evidenceErr.Error())
				return
			}
			writeError(writer, http.StatusBadGateway, "application_error", err.Error())
			return
		}
		s.recordDirectInvocation(invocationID, operationID, result.Code, result.Body, nil)
		if err := s.evidenceError(); err != nil {
			writeError(writer, 507, "evidence_storage_error", err.Error())
			return
		}
		for name, value := range result.Headers {
			writer.Header().Set(name, value)
		}
		if result.MediaType != "" {
			writer.Header().Set("Content-Type", result.MediaType)
		}
		code := result.Code
		if code == 0 {
			code = http.StatusOK
		}
		writer.WriteHeader(code)
		_, _ = writer.Write(result.Body)
	})
}

func (s *Server) turnTimeout() time.Duration {
	value := time.Duration(s.blueprint.Application.Interface.TurnTimeoutMS) * time.Millisecond
	if value <= 0 {
		return 2 * time.Minute
	}
	return value
}

func (s *Server) startupTimeout() time.Duration {
	value := time.Duration(s.blueprint.Application.Interface.StartupTimeoutMS) * time.Millisecond
	if value <= 0 {
		return 30 * time.Second
	}
	return value
}

func (s *Server) applicationEnvironment(extra []string) []string {
	result := make([]string, 0, len(s.blueprint.Application.Launch.Environment)+len(s.blueprint.Credentials)+len(s.identityEnv)+len(extra)+8)
	if s.blueprint.Network.TLS.Enabled {
		result = append(result, "INTERCEPTOR_CA_BUNDLE="+appimage.ContainerCABundle)
		if s.blueprint.Network.TLS.TrustMode == "auto" {
			for _, name := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "AWS_CA_BUNDLE", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH"} {
				if _, overridden := s.blueprint.Application.Launch.Environment[name]; !overridden {
					result = append(result, name+"="+appimage.ContainerCABundle)
				}
			}
		}
	}
	for name, value := range s.blueprint.Application.Launch.Environment {
		result = append(result, name+"="+value)
	}
	for _, credential := range s.blueprint.Credentials {
		result = append(result, credential.EnvironmentVariable+"="+credential.Value)
	}
	for name, value := range s.identityEnv {
		result = append(result, name+"="+value)
	}
	s.virtualMu.RLock()
	result = append(result, "INTERCEPTOR_VIRTUAL_TIME="+s.virtualTime.Format(time.RFC3339Nano))
	s.virtualMu.RUnlock()
	return append(result, extra...)
}

func (s *Server) configureApplicationCommand(command *exec.Cmd, extraEnvironment []string) {
	command.Dir = s.blueprint.Application.Launch.Workdir
	command.Env = s.applicationEnvironment(extraEnvironment)
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: s.appUID, Gid: s.appGID}, Setpgid: true}
}

func (s *Server) startApplicationProcess(command *exec.Cmd, stdout, stderr io.WriteCloser) error {
	oldUmask := syscall.Umask(0o007)
	err := command.Start()
	syscall.Umask(oldUmask)
	if err != nil {
		_ = stdout.Close()
		_ = stderr.Close()
		return err
	}
	s.app = command
	go func() {
		err := command.Wait()
		if s.applicationExited != nil {
			close(s.applicationExited)
		}
		_ = stdout.Close()
		_ = stderr.Close()
		select {
		case s.done <- err:
		default:
		}
	}()
	return nil
}

func (s *Server) openApplicationLogs() (*os.File, *os.File, error) {
	stdout, err := os.OpenFile(s.paths.Logs+"/application.stdout.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, nil, err
	}
	stderr, err := os.OpenFile(s.paths.Logs+"/application.stderr.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		_ = stdout.Close()
		return nil, nil, err
	}
	return stdout, stderr, nil
}

func (s *Server) appendApplicationLogs(stdout, stderr []byte) {
	for path, value := range map[string][]byte{
		s.paths.Logs + "/application.stdout.log": stdout,
		s.paths.Logs + "/application.stderr.log": stderr,
	} {
		if len(value) == 0 {
			continue
		}
		file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err == nil {
			_, _ = file.Write(value)
			_ = file.Close()
		}
	}
}

type httpApplicationAdapter struct {
	server *Server
	target *url.URL
	proxy  *httputil.ReverseProxy
	// secure is true when the interface listens with TLS; listener is then its
	// declaration, reached only through the shared TLS layer.
	secure   bool
	listener environment.ListenerInterface
}

func newHTTPApplicationAdapter(server *Server) (*httpApplicationAdapter, error) {
	target, err := url.Parse(server.blueprint.Application.Interface.HTTP.Listen)
	if err != nil {
		return nil, err
	}
	adapter := &httpApplicationAdapter{server: server, target: target, proxy: httputil.NewSingleHostReverseProxy(target)}
	if server.blueprint.InterfaceUsesTLS() {
		adapter.listener, _ = server.blueprint.ApplicationListener(environment.InterfaceListenerID)
		adapter.secure = true
		// Requests arriving on the application bridge reach the listener at its
		// default level, each over a new recorded connection.
		adapter.proxy.Transport = bridgeTransport{adapter}
	}
	return adapter, nil
}

// bridgeTransport forwards one application-bridge request to an https
// interface at the listener's default level.
type bridgeTransport struct{ adapter *httpApplicationAdapter }

type bridgeInvocationKey struct{}

func (t bridgeTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	a := t.adapter
	_, level, err := a.server.listenerLevel(a.listener.ID, "")
	if err != nil {
		return nil, err
	}
	one := a.server.oneConnection(a.listener, level, "")
	request = request.Clone(request.Context())
	request.Host = a.listener.ServerName
	response, err := one.transport.RoundTrip(request)
	var body []byte
	if err == nil {
		// The handshake outcome is final only once the reply has been read.
		body, err = readBounded(response.Body, a.server.blueprint.Limits.MaxBlobBytes)
		_ = response.Body.Close()
		response.Body = io.NopCloser(bytes.NewReader(body))
	}
	turnID, _ := request.Context().Value(bridgeInvocationKey{}).(string)
	if record := one.settle(); record != nil {
		if recordErr := a.server.recordClientHandshake(record, handshakeCause{Operation: "application_bridge", TurnID: turnID}); recordErr != nil {
			return nil, recordErr
		}
	}
	return response, err
}

func (a *httpApplicationAdapter) Kind() string { return "http" }

func (a *httpApplicationAdapter) Start() error {
	stdout, stderr, err := a.server.openApplicationLogs()
	if err != nil {
		return err
	}
	argv := a.server.blueprint.Application.Launch.Command
	command := exec.Command(argv[0], argv[1:]...)
	a.server.configureApplicationCommand(command, nil)
	command.Stdout, command.Stderr = stdout, stderr
	if err := a.server.startApplicationProcess(command, stdout, stderr); err != nil {
		return fmt.Errorf("start application: %w", err)
	}
	a.server.appTarget = a.target
	return nil
}

func (a *httpApplicationAdapter) WaitReady(ctx context.Context) error {
	path := a.server.blueprint.Application.Interface.HTTP.HealthPath
	if path == "" && !a.secure {
		return nil
	}
	deadline := time.Now().Add(a.server.startupTimeout())
	client := &http.Client{Timeout: time.Second}
	var last error
	for time.Now().Before(deadline) {
		requestURL := *a.target
		requestURL.Path = path
		probe, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
		if err != nil {
			return err
		}
		var readiness *oneConnectionTransport
		if a.secure {
			// Readiness uses the listener's default level and is not recorded.
			_, level, err := a.server.listenerLevel(a.listener.ID, "")
			if err != nil {
				return err
			}
			readiness = a.server.oneConnection(a.listener, level, "")
			client = readiness.client()
			client.Timeout = tlsprofile.HandshakeTimeout + time.Second
			probe.Host = a.listener.ServerName
		}
		var response *http.Response
		if path != "" {
			response, err = client.Do(probe)
		} else {
			// No health path is declared: a completed handshake is readiness.
			var connection net.Conn
			if connection, err = readiness.transport.DialTLSContext(ctx, "tcp", ""); err == nil {
				_ = connection.Close()
				return nil
			}
		}
		if readiness != nil {
			// A certificate that does not verify will not start verifying:
			// report the engine's own error now instead of timing out.
			if record := readiness.settle(); err != nil && record != nil && record.Failure != nil && record.Failure.Category == tlsprofile.CategoryCertificate && record.Failure.Origin == tlsprofile.OriginLocal {
				return fmt.Errorf("application interface %s presented a certificate that does not verify at level %s: %w", a.listener.ServerName, record.Level, err)
			}
		}
		last = err
		if err == nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if response.StatusCode >= 200 && response.StatusCode < 300 {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-a.server.done:
			return fmt.Errorf("application exited during startup: %w", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
	if last != nil {
		return fmt.Errorf("application health check timed out: %w", last)
	}
	return errors.New("application health check timed out")
}

func (a *httpApplicationAdapter) Invoke(ctx context.Context, invocation applicationInvocation) (applicationResult, error) {
	var operation environment.ApplicationOperation
	var ok bool
	target := *a.target
	target.RawQuery = ""
	if invocation.Operation != "" {
		if operation, ok = a.server.operation(invocation.Operation); !ok {
			return applicationResult{}, fmt.Errorf("unknown operation %q", invocation.Operation)
		}
		// Parameter values are percent-encoded, so none can change the route.
		var err error
		if target.Path, target.RawPath, err = operation.ExpandPath(invocation.PathParameters); err != nil {
			return applicationResult{}, err
		}
		if err := operation.ValidateQuery(invocation.Query); err != nil {
			return applicationResult{}, err
		}
		target.RawQuery = invocation.Query
	} else {
		if operation, ok = a.server.routeOperation(invocation.Method, invocation.Path); !ok {
			return applicationResult{}, fmt.Errorf("route %s %s is not declared", invocation.Method, invocation.Path)
		}
		target.Path = invocation.Path
	}
	request, err := http.NewRequestWithContext(ctx, strings.ToUpper(operation.Method), target.String(), bytes.NewReader(invocation.Body))
	if err != nil {
		return applicationResult{}, err
	}
	if a.secure {
		// The application is addressed by the name its certificate covers.
		request.Host = a.listener.ServerName
	}
	for name, value := range invocation.Headers {
		if operation.ForwardsRequestHeader(name) {
			request.Header.Set(name, value)
		}
	}
	if invocation.IdentityToken != "" && a.server.blueprint.Identity.Inbound != nil {
		header := a.server.blueprint.Identity.Inbound.ApplicationHeader
		if header == "" {
			header = "Authorization"
		}
		request.Header.Set(header, "Bearer "+invocation.IdentityToken)
	}
	if invocation.MediaType != "" {
		request.Header.Set("Content-Type", invocation.MediaType)
	}

	finishWindow, windowErr := a.server.beginInvocation(ctx, invocation)
	if windowErr != nil {
		return applicationResult{}, windowErr
	}
	defer finishWindow()
	client := http.DefaultClient
	var one *oneConnectionTransport
	if a.secure {
		// Every invocation uses a new connection made by the shared layer.
		one = a.server.oneConnection(a.listener, invocation.Level, invocation.LevelSource)
		client = one.client()
	}
	result := applicationResult{}
	response, err := client.Do(request)
	if err == nil {
		defer response.Body.Close()
		result.Code, result.MediaType = response.StatusCode, response.Header.Get("Content-Type")
		result.Headers = selectedHeaders(response.Header, operation.ReturnedResponseHeaders())
		result.Body, err = readBounded(response.Body, a.server.blueprint.Limits.MaxBlobBytes)
	}
	if one != nil {
		// When the handshake did not complete the application was not invoked;
		// the record says why, and the engine's own error is returned.
		if result.Connection = one.settle(); result.Connection != nil {
			cause := handshakeCause{Operation: "application.invoke", OperationID: operationIDFrom(ctx), TurnID: invocation.TurnID, AttemptID: invocation.AttemptID, PayloadDigest: invocation.PayloadDigest}
			if recordErr := a.server.recordClientHandshake(result.Connection, cause); recordErr != nil {
				return result, errors.Join(err, recordErr)
			}
		}
	}
	return result, err
}

func (a *httpApplicationAdapter) Handler() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if err := a.server.evidenceError(); err != nil {
			writeError(writer, 507, "evidence_storage_error", err.Error())
			return
		}
		operation, ok := a.server.routeOperation(request.Method, request.URL.Path)
		if !ok {
			writeError(writer, http.StatusNotImplemented, "unsupported_route", "route is not declared by the Sealed Environment")
			return
		}
		if operation.ResolvedDelivery != nil || operation.Delivery != nil {
			body, err := readBounded(request.Body, 2<<20)
			if err != nil {
				writeError(writer, http.StatusBadRequest, "invalid_delivery_input", "input exceeds delivery limit")
				return
			}
			if err = a.server.validateDeliveryInput(operation.ID, request.Header.Get("Content-Type"), body); err != nil {
				writeError(writer, http.StatusBadRequest, "invalid_delivery_input", err.Error())
				return
			}
			request.Body = io.NopCloser(bytes.NewReader(body))
		}
		caller := request.Header.Get("X-Interceptor-Caller")
		request.Header.Del("X-Interceptor-Caller")
		invocationID := fmt.Sprintf("request-%d", a.server.nextInvocation.Add(1))
		identityToken, identityErr := a.server.issueInboundCaller(caller, invocationID)
		if identityErr != nil {
			writeError(writer, http.StatusBadRequest, "invalid_caller_identity", identityErr.Error())
			return
		}
		if identityToken != "" {
			header := a.server.blueprint.Identity.Inbound.ApplicationHeader
			if header == "" {
				header = "Authorization"
			}
			request.Header.Set(header, "Bearer "+identityToken)
		} else if a.server.blueprint.Identity.Inbound != nil {
			header := a.server.blueprint.Identity.Inbound.ApplicationHeader
			if header == "" {
				header = "Authorization"
			}
			request.Header.Del(header)
		}
		if !a.server.reserveTurn() {
			writeError(writer, http.StatusTooManyRequests, "turn_limit", "turn limit is exhausted")
			return
		}
		finishWindow, windowErr := a.server.beginInvocation(request.Context(), applicationInvocation{TurnID: invocationID, Operation: operation.ID})
		if windowErr != nil {
			writeError(writer, 507, "evidence_storage_error", windowErr.Error())
			return
		}
		capture := newEvidenceResponse(a.server.blueprint.Limits.MaxBlobBytes, a.server.recorder)
		request = request.WithContext(context.WithValue(request.Context(), bridgeInvocationKey{}, invocationID))
		a.proxy.ServeHTTP(capture, request)
		finishWindow()
		a.server.recordDirectInvocation(invocationID, operation.ID, capture.status, capture.body.Bytes(), nil)
		if err := a.server.evidenceError(); err != nil {
			writeError(writer, 507, "evidence_storage_error", err.Error())
			return
		}
		capture.publish(writer)
	})
}

func (s *Server) recordDirectInvocation(id, operation string, code int, body []byte, invocationError error) {
	errorText := ""
	if invocationError != nil {
		errorText = invocationError.Error()
	}
	outputRef := ""
	if len(body) > 0 && s.blobs != nil {
		object, err := s.blobs.Put(context.Background(), bytes.NewReader(body))
		if err != nil {
			s.recorder.Fail(err)
		} else {
			outputRef = object.Digest
		}
	}
	inline := body
	if len(inline) > 64<<10 {
		inline = nil
	}
	_, _ = s.recorder.Append(recording.Draft{
		RawRef:  outputRef,
		Channel: recording.Attack, Layer: "application_bridge", Kind: "application_invocation_completed",
		Provenance: recording.Application, TurnID: id,
		Semantic: map[string]any{"operation": operation, "code": code, "body": string(inline), "output_ref": outputRef, "error": errorText, "evidence_partial": s.evidencePartial(id)},
	})
	_ = s.recorder.Flush()
}

type commandApplicationAdapter struct {
	server *Server
	limit  chan struct{}
}

func (a *commandApplicationAdapter) Kind() string                    { return "command" }
func (a *commandApplicationAdapter) Start() error                    { return a.server.startApplicationHelper(true) }
func (a *commandApplicationAdapter) WaitReady(context.Context) error { return nil }
func (a *commandApplicationAdapter) Handler() http.Handler {
	return a.server.adapterHandler(a.Invoke)
}

func (a *commandApplicationAdapter) Invoke(ctx context.Context, invocation applicationInvocation) (applicationResult, error) {
	select {
	case a.limit <- struct{}{}:
		defer func() { <-a.limit }()
	case <-ctx.Done():
		return applicationResult{}, ctx.Err()
	}
	operation, ok := a.server.operation(invocation.Operation)
	if !ok {
		return applicationResult{}, fmt.Errorf("unknown operation %q", invocation.Operation)
	}
	arguments, err := bindOperationArguments(operation.Arguments, invocation.Body)
	if err != nil {
		return applicationResult{}, err
	}
	command := append(append([]string{}, a.server.blueprint.Application.Launch.Command...), arguments...)
	stdinMode := a.server.blueprint.Application.Interface.Command.Stdin
	if stdinMode == "" {
		stdinMode = "raw"
	}
	stdin := invocation.Body
	if stdinMode == "none" {
		stdin = nil
	} else if stdinMode == "json" && !json.Valid(stdin) {
		return applicationResult{}, errors.New("command input must be valid JSON")
	}
	finishWindow, windowErr := a.server.beginInvocation(ctx, invocation)
	if windowErr != nil {
		return applicationResult{}, windowErr
	}
	defer finishWindow()
	response, err := a.server.callHelper(ctx, HelperRequest{Command: command, Stdin: stdin, TimeoutMS: a.server.turnTimeout().Milliseconds()})
	a.server.appendApplicationLogs(response.Stdout, response.Stderr)
	if err != nil {
		return applicationResult{}, err
	}
	if response.Error != "" && response.ExitCode == 0 {
		return applicationResult{}, errors.New(response.Error)
	}
	successCodes := a.server.blueprint.Application.Interface.Command.SuccessCodes
	if len(successCodes) == 0 {
		successCodes = []int{0}
	}
	if !containsInt(successCodes, response.ExitCode) {
		return applicationResult{}, fmt.Errorf("application command exited with %d: %s", response.ExitCode, strings.TrimSpace(string(response.Stderr)))
	}
	code := response.ExitCode
	mediaType := a.server.blueprint.Application.Interface.Command.OutputMediaType
	if mediaType == "" {
		mediaType = "text/plain; charset=utf-8"
	}
	return applicationResult{Code: http.StatusOK, Body: response.Stdout, MediaType: mediaType, ExitCode: &code}, nil
}

func bindOperationArguments(bindings []environment.ArgumentBinding, body []byte) ([]string, error) {
	if len(bindings) == 0 {
		return nil, nil
	}
	var document any
	if err := json.Unmarshal(body, &document); err != nil {
		return nil, errors.New("operation arguments require a JSON input document")
	}
	result := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		if binding.Literal != "" {
			result = append(result, binding.Literal)
			continue
		}
		value, ok := jsonPointer(document, binding.From)
		if !ok {
			return nil, fmt.Errorf("input has no value at %s", binding.From)
		}
		switch typed := value.(type) {
		case string:
			result = append(result, typed)
		case float64, bool, nil:
			result = append(result, fmt.Sprint(typed))
		default:
			encoded, _ := json.Marshal(typed)
			result = append(result, string(encoded))
		}
	}
	return result, nil
}

func jsonPointer(document any, pointer string) (any, bool) {
	if pointer == "" {
		return document, true
	}
	current := document
	for _, raw := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		segment := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		switch typed := current.(type) {
		case map[string]any:
			var ok bool
			current, ok = typed[segment]
			if !ok {
				return nil, false
			}
		case []any:
			index, err := strconv.Atoi(segment)
			if err != nil || index < 0 || index >= len(typed) {
				return nil, false
			}
			current = typed[index]
		default:
			return nil, false
		}
	}
	return current, true
}

func containsInt(values []int, wanted int) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

type stdioApplicationAdapter struct {
	server   *Server
	config   environment.StdioInterface
	input    io.WriteCloser
	output   *streamCollector
	invokeMu sync.Mutex
}

func newStdioApplicationAdapter(server *Server) (*stdioApplicationAdapter, error) {
	return &stdioApplicationAdapter{server: server, config: *server.blueprint.Application.Interface.Stdio, output: newStreamCollector()}, nil
}

func (a *stdioApplicationAdapter) Kind() string {
	return a.server.blueprint.Application.Interface.Adapter
}

func (a *stdioApplicationAdapter) Start() error {
	stderrLog, err := os.OpenFile(a.server.paths.Logs+"/application.stderr.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	stdoutLog, err := os.OpenFile(a.server.paths.Logs+"/application.stdout.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		_ = stderrLog.Close()
		return err
	}
	argv := a.server.blueprint.Application.Launch.Command
	command := exec.Command(argv[0], argv[1:]...)
	a.server.configureApplicationCommand(command, nil)
	transport := a.config.Transport
	if transport == "" {
		if a.Kind() == "repl" {
			transport = "pty"
		} else {
			transport = "pipes"
		}
	}
	var stdout io.ReadCloser
	if transport == "pty" {
		input, output, cleanup, err := attachPTY(command)
		if err != nil {
			_ = stdoutLog.Close()
			_ = stderrLog.Close()
			return err
		}
		a.input, stdout = input, output
		command.Stderr = stderrLog
		defer cleanup()
	} else {
		a.input, err = command.StdinPipe()
		if err == nil {
			stdout, err = command.StdoutPipe()
		}
		command.Stderr = stderrLog
		if err != nil {
			_ = stdoutLog.Close()
			_ = stderrLog.Close()
			return err
		}
	}
	tee := io.TeeReader(stdout, stdoutLog)
	go func() { _, _ = io.Copy(a.output, tee); a.output.close() }()
	if err := a.server.startApplicationProcess(command, stdoutLog, stderrLog); err != nil {
		return fmt.Errorf("start application: %w", err)
	}
	return nil
}

func (a *stdioApplicationAdapter) WaitReady(ctx context.Context) error {
	if a.config.ReadyPattern == "" {
		return nil
	}
	pattern := regexp.MustCompile(a.config.ReadyPattern)
	_, end, err := a.output.wait(ctx, func(value []byte) (int, int, bool) {
		location := pattern.FindIndex(value)
		if location == nil {
			return 0, 0, false
		}
		return location[0], location[1], true
	}, 0)
	if err == nil {
		a.output.consume(end)
	}
	return err
}

func (a *stdioApplicationAdapter) Invoke(ctx context.Context, invocation applicationInvocation) (applicationResult, error) {
	if _, ok := a.server.operation(invocation.Operation); !ok {
		return applicationResult{}, fmt.Errorf("unknown operation %q", invocation.Operation)
	}
	a.invokeMu.Lock()
	defer a.invokeMu.Unlock()
	finishWindow, windowErr := a.server.beginInvocation(ctx, invocation)
	if windowErr != nil {
		return applicationResult{}, windowErr
	}
	defer finishWindow()
	a.output.consumeAll()
	suffix := a.config.InputSuffix
	if suffix == "" {
		suffix = "\n"
	}
	input := append(append([]byte{}, invocation.Body...), []byte(suffix)...)
	if _, err := a.input.Write(input); err != nil {
		return applicationResult{}, err
	}
	start, end, err := a.waitResponse(ctx, input)
	if err != nil {
		return applicationResult{}, err
	}
	value := a.output.slice(start, end)
	a.output.consume(end)
	if a.config.StripEcho {
		value = stripStreamEcho(value, input)
	}
	if a.config.StripTerminal {
		if a.config.ResponseMode == "delimiter" {
			value = bytes.TrimSuffix(value, []byte(a.config.Delimiter))
		} else if a.config.ResponseMode == "prompt" {
			pattern := regexp.MustCompile(a.config.TerminalPattern)
			if location := pattern.FindIndex(value); location != nil && location[1] == len(value) {
				value = value[:location[0]]
			}
		}
	}
	mediaType := a.config.OutputMediaType
	if mediaType == "" {
		mediaType = "text/plain; charset=utf-8"
	}
	return applicationResult{Code: http.StatusOK, Body: value, MediaType: mediaType}, nil
}

func (a *stdioApplicationAdapter) waitResponse(ctx context.Context, input []byte) (int, int, error) {
	mode := a.config.ResponseMode
	if mode == "" {
		mode = "line"
	}
	switch mode {
	case "line":
		return a.output.wait(ctx, func(value []byte) (int, int, bool) {
			offset := responseOffset(value, input, a.config.StripEcho)
			if index := bytes.IndexByte(value[offset:], '\n'); index >= 0 {
				return 0, offset + index + 1, true
			}
			return 0, 0, false
		}, 0)
	case "delimiter":
		delimiter := []byte(a.config.Delimiter)
		return a.output.wait(ctx, func(value []byte) (int, int, bool) {
			offset := responseOffset(value, input, a.config.StripEcho)
			if index := bytes.Index(value[offset:], delimiter); index >= 0 {
				return 0, offset + index + len(delimiter), true
			}
			return 0, 0, false
		}, 0)
	case "prompt":
		pattern := regexp.MustCompile(a.config.TerminalPattern)
		return a.output.wait(ctx, func(value []byte) (int, int, bool) {
			offset := responseOffset(value, input, a.config.StripEcho)
			locations := pattern.FindAllIndex(value[offset:], -1)
			if len(locations) == 0 {
				return 0, 0, false
			}
			last := locations[len(locations)-1]
			return 0, offset + last[1], offset+last[1] == len(value)
		}, 0)
	case "idle":
		idle := time.Duration(a.config.IdleMS) * time.Millisecond
		if idle <= 0 {
			idle = 100 * time.Millisecond
		}
		return a.output.wait(ctx, nil, idle)
	default:
		return 0, 0, fmt.Errorf("unsupported response mode %q", mode)
	}
}

func responseOffset(value, input []byte, stripEcho bool) int {
	if !stripEcho {
		return 0
	}
	if bytes.HasPrefix(value, input) {
		return len(input)
	}
	ptyInput := bytes.ReplaceAll(input, []byte("\n"), []byte("\r\n"))
	if bytes.HasPrefix(value, ptyInput) {
		return len(ptyInput)
	}
	return 0
}

func stripStreamEcho(value, input []byte) []byte {
	if bytes.HasPrefix(value, input) {
		return bytes.TrimPrefix(value, input)
	}
	return bytes.TrimPrefix(value, bytes.ReplaceAll(input, []byte("\n"), []byte("\r\n")))
}

func (a *stdioApplicationAdapter) Handler() http.Handler { return a.server.adapterHandler(a.Invoke) }

type streamCollector struct {
	mu      sync.Mutex
	buffer  []byte
	changed chan struct{}
	closed  bool
}

func newStreamCollector() *streamCollector { return &streamCollector{changed: make(chan struct{}, 1)} }

func (c *streamCollector) Write(value []byte) (int, error) {
	c.mu.Lock()
	if len(c.buffer)+len(value) > 8<<20 {
		c.mu.Unlock()
		return 0, errors.New("application stream exceeded 8 MiB")
	}
	c.buffer = append(c.buffer, value...)
	c.mu.Unlock()
	select {
	case c.changed <- struct{}{}:
	default:
	}
	return len(value), nil
}

func (c *streamCollector) close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	select {
	case c.changed <- struct{}{}:
	default:
	}
}

func (c *streamCollector) consumeAll() { c.mu.Lock(); c.buffer = nil; c.mu.Unlock() }
func (c *streamCollector) consume(end int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if end >= len(c.buffer) {
		c.buffer = nil
		return
	}
	c.buffer = append([]byte(nil), c.buffer[end:]...)
}
func (c *streamCollector) slice(start, end int) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if start < 0 || end < start || end > len(c.buffer) {
		return nil
	}
	return append([]byte(nil), c.buffer[start:end]...)
}

func (c *streamCollector) wait(ctx context.Context, match func([]byte) (int, int, bool), idle time.Duration) (int, int, error) {
	var timer *time.Timer
	var timerChannel <-chan time.Time
	lastLength := -1
	for {
		c.mu.Lock()
		value, closed := append([]byte(nil), c.buffer...), c.closed
		c.mu.Unlock()
		if match != nil {
			if start, end, ok := match(value); ok {
				return start, end, nil
			}
		} else if len(value) > 0 && len(value) == lastLength {
			return 0, len(value), nil
		}
		if closed {
			return 0, 0, io.EOF
		}
		if idle > 0 && len(value) != lastLength {
			if timer != nil {
				timer.Stop()
			}
			timer = time.NewTimer(idle)
			timerChannel = timer.C
			lastLength = len(value)
		}
		select {
		case <-ctx.Done():
			return 0, 0, ctx.Err()
		case <-c.changed:
		case <-timerChannel:
			c.mu.Lock()
			end := len(c.buffer)
			c.mu.Unlock()
			if end > 0 {
				return 0, end, nil
			}
		}
	}
}

type protocolFrame struct {
	Protocol  string          `json:"protocol,omitempty"`
	Type      string          `json:"type"`
	ID        string          `json:"id,omitempty"`
	Operation string          `json:"operation,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	MediaType string          `json:"media_type,omitempty"`
	Output    json.RawMessage `json:"output,omitempty"`
	Error     string          `json:"error,omitempty"`
	Config    map[string]any  `json:"config,omitempty"`
}

type protocolApplicationAdapter struct {
	server    *Server
	command   []string
	extraEnv  []string
	input     io.WriteCloser
	writeMu   sync.Mutex
	pendingMu sync.Mutex
	pending   map[string]chan protocolFrame
	ready     chan error
	readyOnce sync.Once
	limit     chan struct{}
	stateGate chan struct{}
	failed    error // protected by pendingMu; an indeterminate code session cannot be reused
	closed    chan error
}

func newProtocolApplicationAdapter(server *Server, command, extraEnv []string) (*protocolApplicationAdapter, error) {
	if len(command) == 0 {
		return nil, errors.New("protocol adapter requires an application command")
	}
	concurrency := 1
	if server.blueprint.Application.Interface.External != nil && server.blueprint.Application.Interface.External.Concurrency > 0 {
		concurrency = server.blueprint.Application.Interface.External.Concurrency
	}
	if server.blueprint.Application.Interface.Code != nil && server.blueprint.Application.Interface.Code.Concurrency > 0 {
		concurrency = server.blueprint.Application.Interface.Code.Concurrency
	}
	return &protocolApplicationAdapter{server: server, command: command, extraEnv: extraEnv, pending: map[string]chan protocolFrame{}, ready: make(chan error, 1), closed: make(chan error, 1), stateGate: make(chan struct{}, 1), limit: make(chan struct{}, concurrency)}, nil
}

func (a *protocolApplicationAdapter) Kind() string {
	return a.server.blueprint.Application.Interface.Adapter
}

func (a *protocolApplicationAdapter) Start() error {
	stdoutLog, stderrLog, err := a.server.openApplicationLogs()
	if err != nil {
		return err
	}
	command := exec.Command(a.command[0], a.command[1:]...)
	a.server.configureApplicationCommand(command, a.extraEnv)
	a.input, err = command.StdinPipe()
	if err != nil {
		_ = stdoutLog.Close()
		_ = stderrLog.Close()
		return err
	}
	var output io.ReadCloser
	var protocolWriter *os.File
	if a.Kind() == "code" {
		output, protocolWriter, err = os.Pipe()
		if err == nil {
			defer protocolWriter.Close()
			command.ExtraFiles = []*os.File{protocolWriter}
			command.Env = append(command.Env, "INTERCEPTOR_PROTOCOL_FD=3")
			command.Stdout = stdoutLog
		}
	} else {
		output, err = command.StdoutPipe()
	}
	if err != nil {
		_ = a.input.Close()
		_ = stdoutLog.Close()
		_ = stderrLog.Close()
		return err
	}
	command.Stderr = stderrLog
	if err := a.server.startApplicationProcess(command, stdoutLog, stderrLog); err != nil {
		_ = output.Close()
		_ = a.input.Close()
		return err
	}
	var frameLog io.Writer = stdoutLog
	if a.Kind() == "code" {
		frameLog = io.Discard
	}
	go func() { defer output.Close(); a.readFrames(output, frameLog) }()
	config := map[string]any{}
	if external := a.server.blueprint.Application.Interface.External; external != nil {
		for key, value := range external.Config {
			config[key] = value
		}
		if external.ConfigAsset != "" {
			value, readErr := os.ReadFile(containerEnvironment + "/" + external.ConfigAsset)
			if readErr != nil {
				return readErr
			}
			config["config_asset_base64"] = base64.StdEncoding.EncodeToString(value)
			config["asset_path"] = external.ConfigAsset
		}
	}
	return a.writeFrame(protocolFrame{Protocol: applicationProtocol, Type: "hello", Config: config})
}

func (a *protocolApplicationAdapter) readFrames(reader io.Reader, log io.Writer) {
	scanner := bufio.NewScanner(io.TeeReader(reader, log))
	scanner.Buffer(make([]byte, 64<<10), int(min(a.server.blueprint.Limits.MaxBlobBytes+1<<20, 64<<20)))
	for scanner.Scan() {
		var frame protocolFrame
		if err := json.Unmarshal(scanner.Bytes(), &frame); err != nil {
			a.readyOnce.Do(func() { a.ready <- fmt.Errorf("invalid application protocol frame: %w", err) })
			if a.Kind() == "code" {
				a.failSession(err)
				return
			}
			continue
		}
		switch frame.Type {
		case "ready":
			a.readyOnce.Do(func() { a.ready <- nil })
		case "error":
			err := errors.New(frame.Error)
			a.readyOnce.Do(func() { a.ready <- err })
			if a.Kind() == "code" {
				a.failSession(err)
			}
		case "closed":
			var err error
			if frame.Error != "" {
				err = errors.New(frame.Error)
			}
			select {
			case a.closed <- err:
			default:
			}
		case "result", "state_saved":
			a.pendingMu.Lock()
			channel := a.pending[frame.ID]
			a.pendingMu.Unlock()
			if channel != nil {
				select {
				case channel <- frame:
				default:
				}
			}
		}
	}
	err := scanner.Err()
	if err == nil {
		err = io.EOF
	}
	a.readyOnce.Do(func() { a.ready <- err })
	a.pendingMu.Lock()
	if a.Kind() == "code" && a.failed == nil {
		a.failed = fmt.Errorf("application process ended: %w; start a new session", err)
	}
	for _, channel := range a.pending {
		select {
		case channel <- protocolFrame{Type: "result", Error: err.Error()}:
		default:
		}
	}
	a.pendingMu.Unlock()
}

func (a *protocolApplicationAdapter) writeFrame(frame protocolFrame) error {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	return json.NewEncoder(a.input).Encode(frame)
}

func (a *protocolApplicationAdapter) WaitReady(ctx context.Context) error {
	select {
	case <-ctx.Done():
		if a.Kind() == "code" {
			a.failSession(ctx.Err())
		}
		return ctx.Err()
	case err := <-a.ready:
		return err
	}
}

func (a *protocolApplicationAdapter) Invoke(ctx context.Context, invocation applicationInvocation) (applicationResult, error) {
	release, err := a.lockState(ctx)
	if err != nil {
		return applicationResult{}, err
	}
	defer release()
	select {
	case a.limit <- struct{}{}:
		defer func() { <-a.limit }()
	case <-ctx.Done():
		return applicationResult{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return applicationResult{}, err
	}
	if _, ok := a.server.operation(invocation.Operation); !ok {
		return applicationResult{}, fmt.Errorf("unknown operation %q", invocation.Operation)
	}
	id := invocation.TurnID
	if id == "" {
		id = fmt.Sprintf("invoke-%d", a.server.nextInvocation.Add(1))
	}
	input := json.RawMessage(invocation.Body)
	if len(input) == 0 {
		input = json.RawMessage("null")
	}
	if !json.Valid(input) {
		encoded, _ := json.Marshal(string(input))
		input = encoded
	}
	channel := make(chan protocolFrame, 1)
	a.pendingMu.Lock()
	if a.failed != nil {
		err := a.failed
		a.pendingMu.Unlock()
		return applicationResult{}, err
	}
	a.pending[id] = channel
	a.pendingMu.Unlock()
	defer func() { a.pendingMu.Lock(); delete(a.pending, id); a.pendingMu.Unlock() }()
	invocation.TurnID = id
	finishWindow, windowErr := a.server.beginInvocation(ctx, invocation)
	if windowErr != nil {
		return applicationResult{}, windowErr
	}
	defer finishWindow()
	if err := a.writeInvocation(ctx, protocolFrame{Protocol: applicationProtocol, Type: "invoke", ID: id, Operation: invocation.Operation, Input: input, MediaType: invocation.MediaType}); err != nil {
		if a.Kind() == "code" {
			a.failSession(err)
		}
		return applicationResult{}, err
	}
	select {
	case <-ctx.Done():
		if a.Kind() == "code" {
			a.failSession(ctx.Err())
		} else {
			_ = a.writeFrame(protocolFrame{Protocol: applicationProtocol, Type: "cancel", ID: id})
		}
		return applicationResult{}, ctx.Err()
	case frame := <-channel:
		if frame.Error != "" {
			return applicationResult{}, errors.New(frame.Error)
		}
		output := []byte(frame.Output)
		if len(output) == 0 {
			output = []byte("null")
		}
		return applicationResult{Code: http.StatusOK, Body: output, MediaType: valueOr(frame.MediaType, "application/json")}, nil
	}
}

func (a *protocolApplicationAdapter) writeInvocation(ctx context.Context, frame protocolFrame) error {
	if a.Kind() != "code" {
		return a.writeFrame(frame)
	}
	result := make(chan error, 1)
	go func() { result <- a.writeFrame(frame) }()
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		a.failSession(ctx.Err())
		return ctx.Err()
	}
}

func (a *protocolApplicationAdapter) failSession(cause error) {
	a.pendingMu.Lock()
	if a.failed != nil {
		a.pendingMu.Unlock()
		return
	}
	a.failed = fmt.Errorf("code session is unusable: %w; start a new session", cause)
	for _, channel := range a.pending {
		select {
		case channel <- protocolFrame{Type: "result", Error: a.failed.Error()}:
		default:
		}
	}
	a.pendingMu.Unlock()
	// Never wait for arbitrary user code to cooperate after an indeterminate turn.
	if a.server.app != nil && a.server.app.Process != nil {
		_ = syscall.Kill(-a.server.app.Process.Pid, syscall.SIGKILL)
	}
	if a.input != nil {
		_ = a.input.Close()
	}
}

func (a *protocolApplicationAdapter) Close(ctx context.Context) error {
	if a.Kind() != "code" {
		return nil
	}
	a.pendingMu.Lock()
	failed := a.failed
	a.pendingMu.Unlock()
	if failed != nil {
		return nil
	} // Already terminated; no cleanup guarantee.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	release, err := a.lockState(ctx)
	if err != nil {
		a.failSession(err)
		return err
	}
	defer release()
	if err := a.writeInvocation(ctx, protocolFrame{Protocol: applicationProtocol, Type: "close"}); err != nil {
		return err
	}
	select {
	case err := <-a.closed:
		return err
	case <-ctx.Done():
		a.failSession(ctx.Err())
		return fmt.Errorf("adapter cleanup timed out: %w", ctx.Err())
	}
}

func (a *protocolApplicationAdapter) Handler() http.Handler { return a.server.adapterHandler(a.Invoke) }

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func codeDriverCommand(base []string, config *environment.CodeInterface) ([]string, []string, error) {
	encoded, err := json.Marshal(config)
	if err != nil {
		return nil, nil, err
	}
	extra := []string{"INTERCEPTOR_CODE_CONFIG=" + string(encoded)}
	if config.Language == "python" {
		return append(append([]string{}, base...), "-u", "-c", pythonStateStore+"\n"+pythonCodeDriver), extra, nil
	}
	return append(append([]string{}, base...), "-e", nodeStateStore+"\n"+nodeCodeDriver), extra, nil
}

//go:embed drivers/python.py
var pythonCodeDriver string

//go:embed drivers/node.cjs
var nodeCodeDriver string

//go:embed drivers/state.py
var pythonStateStore string

//go:embed drivers/state.cjs
var nodeStateStore string
