// Package grpcfixture emulates a gRPC dependency from a sealed fixture: a unary
// call to a declared method is answered with that method's fixed response or
// status, and the standard health service reports the declared services as
// serving. It holds no state, so a restored session behaves as a new one.
//
// It is an http.Handler built on grpc-go's ServeHTTP. The shared HTTPS front
// door therefore owns every connection: the shared TLS layer performs the
// handshake, and the connection bound and connection lifetime are the front
// door's.
package grpcfixture

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding"
	// A client that compresses its requests is answered rather than told that
	// the call is unimplemented, which would look like a coverage gap that was
	// never recorded.
	_ "google.golang.org/grpc/encoding/gzip"
	protocodec "google.golang.org/grpc/encoding/proto"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
	"gopkg.in/yaml.v3"

	"github.com/intrusive-ai/interceptor-sandbox/internal/emulators"
	"github.com/intrusive-ai/interceptor-sandbox/internal/tlsprofile"
)

type fixture struct {
	DescriptorSet string        `yaml:"descriptor_set"`
	Methods       []declaration `yaml:"methods"`
}

type declaration struct {
	Method string `yaml:"method"`
	// Response is kept as written so that an empty message ({}) is told apart
	// from no response at all.
	Response yaml.Node `yaml:"response"`
	Status   *struct {
		Code    int    `yaml:"code"`
		Message string `yaml:"message"`
	} `yaml:"status"`
}

// reply is what one declared method answers with: a response or a status.
type reply struct {
	service  string
	input    protoreflect.MessageDescriptor
	response proto.Message
	status   *status.Status
}

// service is a validated fixture.
type service struct {
	descriptorSet string
	files         *protoregistry.Files
	types         *dynamicpb.Types
	methods       map[string]reply
}

// findMethod resolves a full method name (/package.Service/Method) in the
// descriptor set.
func findMethod(files *protoregistry.Files, name string) (protoreflect.MethodDescriptor, error) {
	serviceName, methodName, separated := strings.Cut(strings.TrimPrefix(name, "/"), "/")
	if !strings.HasPrefix(name, "/") || !separated || serviceName == "" || methodName == "" || strings.Contains(methodName, "/") {
		return nil, fmt.Errorf("%q must have the form /package.Service/Method", name)
	}
	found, err := files.FindDescriptorByName(protoreflect.FullName(serviceName))
	described, isService := found.(protoreflect.ServiceDescriptor)
	if err != nil || !isService {
		return nil, fmt.Errorf("%q names service %s, which is not in the descriptor set", name, serviceName)
	}
	method := described.Methods().ByName(protoreflect.Name(methodName))
	if method == nil {
		return nil, fmt.Errorf("%q names method %s, which service %s does not have", name, methodName, serviceName)
	}
	return method, nil
}

func streaming(method protoreflect.MethodDescriptor) bool {
	return method.IsStreamingClient() || method.IsStreamingServer()
}

func load(definition emulators.Definition) (*service, error) {
	// The kind has no options, so any option is an unknown one.
	if err := definition.DecodeOptions(&struct{}{}); err != nil {
		return nil, err
	}
	var parsed fixture
	if err := definition.DecodeFixture(&parsed); err != nil {
		return nil, err
	}
	if parsed.DescriptorSet == "" {
		return nil, definition.FixtureError("descriptor_set", "is required")
	}
	content, err := definition.ReadAsset(parsed.DescriptorSet)
	if err != nil {
		return nil, definition.FixtureError("descriptor_set", "%q cannot be read: %v", parsed.DescriptorSet, err)
	}
	set := &descriptorpb.FileDescriptorSet{}
	if err := proto.Unmarshal(content, set); err != nil {
		return nil, definition.FixtureError("descriptor_set", "%q is not a serialized protobuf file descriptor set: %v", parsed.DescriptorSet, err)
	}
	if len(set.GetFile()) == 0 {
		return nil, definition.FixtureError("descriptor_set", "%q is a file descriptor set with no files", parsed.DescriptorSet)
	}
	files, err := protodesc.NewFiles(set)
	if err != nil {
		return nil, definition.FixtureError("descriptor_set", "%q does not resolve (it must include every file it imports): %v", parsed.DescriptorSet, err)
	}
	loaded := &service{descriptorSet: parsed.DescriptorSet, files: files, types: dynamicpb.NewTypes(files), methods: map[string]reply{}}
	declaredAt := map[string]int{}
	for index, declared := range parsed.Methods {
		field := fmt.Sprintf("methods[%d]", index)
		method, err := findMethod(files, declared.Method)
		if err != nil {
			return nil, definition.FixtureError(field+".method", "%v", err)
		}
		if streaming(method) {
			return nil, definition.FixtureError(field+".method", "%q is a streaming method and only unary methods are covered", declared.Method)
		}
		if first, duplicate := declaredAt[declared.Method]; duplicate {
			return nil, definition.FixtureError(field+".method", "%q is already declared by methods[%d]", declared.Method, first)
		}
		declaredAt[declared.Method] = index
		answer := reply{service: string(method.Parent().FullName()), input: method.Input()}
		switch hasResponse := declared.Response.Kind != 0; {
		case hasResponse == (declared.Status != nil):
			return nil, definition.FixtureError(field, "must set exactly one of response and status")
		case hasResponse:
			if answer.response, err = loaded.response(&declared.Response, method.Output()); err != nil {
				return nil, definition.FixtureError(field+".response", "does not match %s: %v", method.Output().FullName(), err)
			}
		default:
			code := codes.Code(declared.Status.Code)
			if declared.Status.Code < int(codes.Canceled) || declared.Status.Code > int(codes.Unauthenticated) {
				return nil, definition.FixtureError(field+".status.code", "must be a gRPC error status code from %d to %d, got %d", codes.Canceled, codes.Unauthenticated, declared.Status.Code)
			}
			answer.status = status.New(code, declared.Status.Message)
		}
		loaded.methods[declared.Method] = answer
	}
	return loaded, nil
}

// response reads a fixture response, written as protobuf JSON in YAML, strictly
// as the method's output type.
func (s *service) response(written *yaml.Node, output protoreflect.MessageDescriptor) (proto.Message, error) {
	var value any
	if err := written.Decode(&value); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	message := dynamicpb.NewMessage(output)
	if err := (protojson.UnmarshalOptions{Resolver: s.types}).Unmarshal(encoded, message); err != nil {
		return nil, err
	}
	return message, nil
}

// codec hands a fixture method's request to its handler as the bytes that
// arrived, so that a request the descriptor set cannot decode is still
// evidence. Every other message goes through the stock protobuf codec.
type codec struct{ encoding.CodecV2 }

func (c codec) Unmarshal(data mem.BufferSlice, target any) error {
	if raw, ok := target.(*[]byte); ok {
		*raw = data.Materialize()
		return nil
	}
	return c.CodecV2.Unmarshal(data, target)
}

type emulator struct {
	*service
	runtime *emulators.Runtime
}

// call serves every method the health service does not own.
func (e *emulator) call(_ any, stream grpc.ServerStream) error {
	ctx := stream.Context()
	name, _ := grpc.Method(ctx)
	answer, declared := e.methods[name]
	if !declared {
		reason := e.uncovered(name)
		if err := e.runtime.Unsupported(ctx, name, reason); err != nil {
			return err
		}
		return status.Errorf(codes.Unimplemented, "method %s is not implemented: %s", name, reason)
	}
	var raw []byte
	if err := stream.RecvMsg(&raw); err != nil {
		if err == io.EOF {
			return status.Errorf(codes.Internal, "unary call %s ended without a request message", name)
		}
		return err
	}
	detail, decodeErr := e.request(answer.input, raw)
	return e.runtime.Command(ctx, name, detail, func(context.Context) error {
		switch {
		case decodeErr != nil:
			return status.Errorf(codes.Internal, "grpc: error unmarshalling request: %v", decodeErr)
		case answer.status != nil:
			return answer.status.Err()
		}
		return stream.SendMsg(answer.response)
	})
}

// uncovered says why a method has no answer.
func (e *emulator) uncovered(name string) string {
	method, err := findMethod(e.files, name)
	switch {
	case err != nil:
		return "the method is not in the fixture's descriptor set"
	case streaming(method):
		return "streaming methods are not covered"
	}
	return "the fixture declares no response or status for the method"
}

// request is the evidence of one request message: its protobuf JSON form, or
// its digest and size when it does not decode as the method's input type or its
// JSON form exceeds the stored payload bound.
func (e *emulator) request(input protoreflect.MessageDescriptor, raw []byte) (map[string]any, error) {
	message := dynamicpb.NewMessage(input)
	err := proto.UnmarshalOptions{Resolver: e.types}.Unmarshal(raw, message)
	if err == nil {
		encoded, jsonErr := protojson.MarshalOptions{Resolver: e.types}.Marshal(message)
		if jsonErr == nil && (e.runtime.MaxBlobBytes <= 0 || int64(len(encoded)) <= e.runtime.MaxBlobBytes) {
			return map[string]any{"request": json.RawMessage(encoded)}, nil
		}
	}
	return map[string]any{"request_payload": emulators.Payload(raw)}, err
}

// healthCheck records a unary health call by its method name only.
func (e *emulator) healthCheck(ctx context.Context, request any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (response any, err error) {
	err = e.runtime.Command(ctx, info.FullMethod, nil, func(ctx context.Context) error {
		response, err = handler(ctx, request)
		return err
	})
	return response, err
}

// healthWatch records a health watch by its method name only. The watch itself
// runs outside the activity exclusion: it stays open until the application or a
// level switch ends it, and a level switch waits for the exclusion.
func (e *emulator) healthWatch(server any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	// Every other stream is a fixture method, which call records itself.
	if info.FullMethod == grpc_health_v1.Health_Watch_FullMethodName {
		if err := e.runtime.Command(stream.Context(), info.FullMethod, nil, nil); err != nil {
			return err
		}
	}
	return handler(server, stream)
}

func serve(definition emulators.Definition, runtime *emulators.Runtime) (http.Handler, error) {
	loaded, err := load(definition)
	if err != nil {
		return nil, err
	}
	e := &emulator{service: loaded, runtime: runtime}
	server := grpc.NewServer(
		grpc.ForceServerCodecV2(codec{encoding.GetCodecV2(protocodec.Name)}),
		grpc.MaxRecvMsgSize(emulators.MaxMessageBytes),
		grpc.UnknownServiceHandler(e.call),
		grpc.UnaryInterceptor(e.healthCheck),
		grpc.StreamInterceptor(e.healthWatch),
	)
	// The server as a whole ("") is serving from the start.
	checks := health.NewServer()
	for _, answer := range loaded.methods {
		checks.SetServingStatus(answer.service, grpc_health_v1.HealthCheckResponse_SERVING)
	}
	grpc_health_v1.RegisterHealthServer(server, checks)
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		// The front door owns the connection, so the idle timeout is applied to
		// what a call controls: how long it may wait for its request message.
		_ = http.NewResponseController(writer).SetReadDeadline(time.Now().Add(emulators.IdleTimeout))
		// grpc-go answers anything that is not gRPC over HTTP/2 with the
		// ordinary HTTP error.
		server.ServeHTTP(writer, request)
	}), nil
}

// Kind is the grpc_fixture emulator.
var Kind = emulators.Kind{
	Name:     "grpc_fixture",
	Protocol: "grpc",
	Start:    emulators.FixedStart(tlsprofile.StartDirect),
	Fixtures: true,
	Validate: func(definition emulators.Definition) ([]string, error) {
		loaded, err := load(definition)
		if err != nil {
			return nil, err
		}
		return []string{loaded.descriptorSet}, nil
	},
	HTTP: serve,
}
