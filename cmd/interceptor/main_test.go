package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/intrusive-ai/interceptor-sandbox/internal/environment"
)

func TestEnvironmentCommandLifecycle(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "environment")
	for _, arguments := range [][]string{
		{"environment", "init", directory},
		{"environment", "validate", directory, "--json"},
		{"environment", "seal", directory, "--json"},
		{"environment", "inspect", directory, "--json"},
	} {
		var stdout, stderr bytes.Buffer
		if err := run(arguments, &stdout, &stderr); err != nil {
			t.Fatalf("%v failed: %v (%s)", arguments, err, stderr.String())
		}
		if stdout.Len() == 0 {
			t.Fatalf("%v produced no output", arguments)
		}
	}
}

func TestRetiredStandaloneEntrypoints(t *testing.T) {
	for _, command := range []string{"gateway", "restore"} {
		var output bytes.Buffer
		err := run([]string{command}, &output, &output)
		if err == nil {
			t.Fatalf("%s remained independently launchable", command)
		}
	}
}

func TestRunRequiresExplicitProviderAndModel(t *testing.T) {
	var stdout bytes.Buffer
	err := run([]string{"run", "--environment", sealedModelEnvironment(t)}, &stdout, &stdout)
	if err == nil || !strings.Contains(err.Error(), "--allow-model") {
		t.Fatalf("expected explicit provider configuration error, got %v", err)
	}
}

// sealedModelEnvironment is a sealed copy of an example whose application uses
// a model. Whether run needs model options depends on the environment.
func sealedModelEnvironment(t *testing.T) string {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "environment")
	if err := os.CopyFS(directory, os.DirFS("../../examples/delivery-contract-environment")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := environment.Seal(directory, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	return directory
}

// An environment that declares no model endpoint takes no model option: the
// run names the options to remove and reaches no provider.
func TestRunRejectsModelOptionsForAModelFreeEnvironment(t *testing.T) {
	directory := sealedModelEnvironment(t)
	path := filepath.Join(directory, "environment.yaml")
	blueprint, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, line := range strings.Split(string(blueprint), "\n") {
		if !strings.Contains(line, environment.ModelEndpointVariable) {
			kept = append(kept, line)
		}
	}
	if len(kept) == strings.Count(string(blueprint), "\n")+1 {
		t.Fatal("the example no longer declares a model endpoint")
	}
	if err := os.WriteFile(path, []byte(strings.Join(kept, "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := environment.Seal(directory, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	err = runCommand([]string{"--environment", directory, "--model-provider", "invalid-provider", "--allow-model", "model"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--model-provider") || !strings.Contains(err.Error(), "--allow-model") || strings.Contains(err.Error(), "unsupported model provider") {
		t.Fatalf("model options were not rejected by name: %v", err)
	}
}

func TestProviderOptionValidation(t *testing.T) {
	if _, err := validateProviderOptions("bedrock-converse", "", ""); err != nil {
		t.Fatalf("Bedrock should use the AWS SDK credential chain: %v", err)
	}
	if _, err := validateProviderOptions("litellm", "http://127.0.0.1:4000/v1", ""); err != nil {
		t.Fatalf("an unauthenticated local LiteLLM gateway should be supported: %v", err)
	}
	if _, err := resolveProviderOptions(t.Context(), "litellm", "http://127.0.0.1:4000/v1", "", "", "", "none", true); err != nil {
		t.Fatalf("an explicitly unauthenticated production LiteLLM gateway should be supported: %v", err)
	}
	if _, err := resolveProviderOptions(t.Context(), "vertex-gemini", "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1", "", "", "", "api-key", false); err == nil {
		t.Fatal("Vertex should reject API-key authentication")
	}
	if _, err := validateProviderOptions("litellm", "http://127.0.0.1:4000/v1", "MISSING_LITELLM_KEY"); err == nil {
		t.Fatal("an explicitly selected but empty LiteLLM key variable should fail")
	}
	if _, err := validateProviderOptions("openai-responses", "", "OPENAI_API_KEY"); err == nil {
		t.Fatal("OpenAI Responses should require a fixed provider URL")
	}
	if _, err := validateProviderOptions("unknown", "http://provider.example/v1", ""); err == nil {
		t.Fatal("unknown providers should be rejected")
	}
}
