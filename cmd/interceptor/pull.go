package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/console"
)

const consoleKeyVariable = "INTRUSIVE_CONSOLE_API_KEY"

// pullCommand fetches an Environment Blueprint from the INTRUSIVE.AI console.
func pullCommand(arguments []string, stdout io.Writer, stored func(context.Context, string, string) (string, error), transport http.RoundTripper) error {
	flags := flag.NewFlagSet("pull", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	collection := flags.String("collection", "", "collection in the console")
	output := flags.String("output", "", "new or empty directory for the Blueprint")
	address := flags.String("console-url", console.DefaultURL, "https origin of the console")
	keyEnvironment := flags.String("console-api-key-env", "", "host environment variable containing the console API key (default "+consoleKeyVariable+")")
	credentialID := flags.String("console-credential-id", "", "stable host credential ID of the console API key")
	credentialConfig := flags.String("credential-config", "", "host secret-store profile and credential-reference YAML")
	number := 0
	flags.Func("version", "version to fetch instead of the latest", func(value string) error {
		var err error
		if number, err = strconv.Atoi(value); err != nil || number < 1 {
			return errors.New("must be a number from 1")
		}
		return nil
	})
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if flags.NArg() != 0 || *collection == "" || *output == "" {
		return errors.New("usage: interceptor pull --collection <name> [--version <n>] --output <directory> [--console-url <url>] [--console-api-key-env <variable> | --console-credential-id <id> --credential-config <file>]")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	key, err := consoleKey(ctx, *keyEnvironment, *credentialID, *credentialConfig, stored)
	if err != nil {
		return err
	}
	// Another secret in its place must not be sent anywhere.
	if !strings.HasPrefix(key, "isk_") || strings.ContainsAny(key, " \t\r\n") {
		return errors.New("the console API key given is not one made in the console: those start with isk_ and hold no spaces or line breaks")
	}
	client, err := console.New(*address, key, version, transport)
	if err != nil {
		return err
	}
	blueprint, err := client.Pull(ctx, *collection, number, *output)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "Fetched the environment blueprint of %s, version %d, stored %s\nIt is in %s\nNext: interceptor environment seal %s\n",
		blueprint.Collection, blueprint.Version, blueprint.StoredAt.UTC().Format(time.RFC3339), *output, *output)
	return err
}

// consoleKey never names the variable it was given: a key could have been put
// there by mistake.
func consoleKey(ctx context.Context, variable, credentialID, credentialConfig string, stored func(context.Context, string, string) (string, error)) (string, error) {
	if credentialID != "" || credentialConfig != "" {
		if credentialID == "" || credentialConfig == "" || variable != "" {
			return "", errors.New("--console-credential-id and --credential-config are used together, and without --console-api-key-env")
		}
		return stored(ctx, credentialConfig, credentialID)
	}
	if variable == "" {
		variable = consoleKeyVariable
	}
	key := os.Getenv(variable)
	if key == "" {
		return "", errors.New("no console API key: " + consoleKeyVariable + ", or the variable that --console-api-key-env names, is empty; --console-credential-id uses a stored key")
	}
	return key, nil
}
