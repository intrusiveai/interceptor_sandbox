package main

import (
	"context"
	_ "embed"
	"fmt"
	"net"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

// orders.proto compiled to a FileDescriptorSet. The environment gives the
// same file to the grpc_fixture service.
//
//go:embed orders.protoset
var ordersDescriptorSet []byte

const getOrder = "/orders.v1.Orders/GetOrder"

// grpcClient calls one unary method over a grpc-go channel.
type grpcClient struct {
	connection     *grpc.ClientConn
	request, reply protoreflect.MessageDescriptor
}

func openGRPC(s settings, l *link) (client, error) {
	set := &descriptorpb.FileDescriptorSet{}
	if err := proto.Unmarshal(ordersDescriptorSet, set); err != nil {
		return nil, fmt.Errorf("read the embedded orders.protoset: %w", err)
	}
	files, err := protodesc.NewFiles(set)
	if err != nil {
		return nil, fmt.Errorf("read the embedded orders.protoset: %w", err)
	}
	service, err := files.FindDescriptorByName("orders.v1.Orders")
	if err != nil {
		return nil, fmt.Errorf("read the embedded orders.protoset: %w", err)
	}
	method := service.(protoreflect.ServiceDescriptor).Methods().ByName("GetOrder")
	// The passthrough scheme leaves name resolution to the dialer, as with
	// every other client.
	connection, err := grpc.NewClient("passthrough:///"+s.address(),
		grpc.WithTransportCredentials(credentials.NewTLS(l.tls(hostOf(s.address())))),
		grpc.WithContextDialer(func(ctx context.Context, address string) (net.Conn, error) { return l.DialContext(ctx, "tcp", address) }))
	if err != nil {
		return nil, err
	}
	return &grpcClient{connection: connection, request: method.Input(), reply: method.Output()}, nil
}

func (c *grpcClient) roundTrip(ctx context.Context) (any, error) {
	request := dynamicpb.NewMessage(c.request)
	request.Set(c.request.Fields().ByName("order_id"), protoreflect.ValueOfString("o-1"))
	reply := dynamicpb.NewMessage(c.reply)
	if err := c.connection.Invoke(ctx, getOrder, request, reply); err != nil {
		return nil, err
	}
	order := map[string]any{}
	reply.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		order[string(field.Name())] = value.Interface()
		return true
	})
	return order, nil
}

func (c *grpcClient) close() { _ = c.connection.Close() }
