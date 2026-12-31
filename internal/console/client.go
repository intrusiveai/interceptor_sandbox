// Package console fetches Environment Blueprints from the INTRUSIVE.AI console.
package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/intrusive-ai/interceptor-sandbox/internal/digest"
)

// DefaultURL is the production console.
const DefaultURL = "https://console.us.intrusive.ai"

const (
	api           = "/api/v1/"
	blueprintKind = "environment-blueprint"
	replyLimit    = 1 << 20
	requestTime   = 2 * time.Minute
)

// Client reads from one console with one key.
type Client struct {
	origin, key, agent string
	http               *http.Client
}

// New makes a client for a console's https origin. The key goes to that origin
// only: a redirect is not followed. A nil transport is the default one.
func New(origin, key, version string, transport http.RoundTripper) (*Client, error) {
	address, err := url.Parse(origin)
	if err != nil || address.Hostname() == "" || origin != "https://"+address.Host {
		return nil, fmt.Errorf("the console URL must be an https address without a path, such as %s", DefaultURL)
	}
	return &Client{origin: origin, key: key, agent: "interceptor/" + version, http: &http.Client{
		Transport: transport, Timeout: requestTime,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Blueprint is what the console says about one version of an environment
// blueprint.
type Blueprint struct {
	Kind       string    `json:"kind"`
	Collection string    `json:"collection"`
	Version    int       `json:"version"`
	StoredAt   time.Time `json:"created_at"`
	SHA256     string    `json:"sha256"`
	Content    string    `json:"content"`
}

// find asks for a collection's blueprint: the latest, or the version given.
func (c *Client) find(ctx context.Context, collection string, version int) (Blueprint, error) {
	query := url.Values{"kind": {blueprintKind}, "collection": {collection}}
	if version > 0 {
		query.Set("version", strconv.Itoa(version))
	}
	_, body, err := c.get(ctx, api+"files?"+query.Encode(), "", replyLimit)
	if err != nil {
		return Blueprint{}, err
	}
	var found struct {
		Files []Blueprint `json:"files"`
	}
	if err := json.Unmarshal(body, &found); err != nil {
		return Blueprint{}, fmt.Errorf("read the console's answer: %w", err)
	}
	if len(found.Files) == 0 {
		return Blueprint{}, fmt.Errorf("the console holds no environment blueprint in collection %q", collection)
	}
	one := found.Files[0]
	if len(found.Files) != 1 || one.Kind != blueprintKind || one.Collection != collection || version > 0 && one.Version != version {
		return Blueprint{}, fmt.Errorf("the console was asked for one environment blueprint of collection %q and answered with %d files, the first being %q of %q, version %d", collection, len(found.Files), one.Kind, one.Collection, one.Version)
	}
	if !digest.Valid(one.SHA256) || !strings.HasPrefix(one.Content, api) {
		return Blueprint{}, fmt.Errorf("the console describes the blueprint with sha256 %q and content %q, which cannot be used", one.SHA256, one.Content)
	}
	return one, nil
}

// download gets the archive of a blueprint, in as many parts as the console
// needs to send it.
func (c *Client) download(ctx context.Context, blueprint Blueprint) ([]byte, error) {
	var archive []byte
	for {
		have := int64(len(archive))
		response, part, err := c.get(ctx, blueprint.Content, fmt.Sprintf("bytes=%d-", have), archiveLimit-have)
		if err != nil {
			return nil, err
		}
		if response.StatusCode == http.StatusOK && have == 0 {
			return part, nil
		}
		var first, last, size int64
		span := response.Header.Get("Content-Range")
		if _, err := fmt.Sscanf(span, "bytes %d-%d/%d", &first, &last, &size); err != nil || first != have || last < first || last >= size || last-first+1 != int64(len(part)) {
			return nil, fmt.Errorf("the console was asked for the archive from byte %d and answered with %d bytes and Content-Range %q", have, len(part), span)
		}
		if size > archiveLimit {
			return nil, fmt.Errorf("the archive has %d bytes, and at most %d are accepted", size, archiveLimit)
		}
		archive = append(archive, part...)
		if last+1 == size {
			return archive, nil
		}
	}
}

func (c *Client) get(ctx context.Context, path, span string, limit int64) (*http.Response, []byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.origin+path, nil)
	if err != nil {
		return nil, nil, err
	}
	request.Header.Set("Authorization", "Bearer "+c.key)
	request.Header.Set("User-Agent", c.agent)
	if span != "" {
		request.Header.Set("Range", span)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, nil, fmt.Errorf("ask the console: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read the console's answer: %w", err)
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusPartialContent {
		return nil, nil, c.refusal(response, body)
	}
	if int64(len(body)) > limit {
		return nil, nil, fmt.Errorf("the console's answer has more than %d bytes", limit)
	}
	return response, body, nil
}

// refusal is the console's own message, with the request ID its support needs.
func (c *Client) refusal(response *http.Response, body []byte) error {
	var answer struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &answer) // Without a message, the status says what there is to say.
	message := "the console answered: " + answer.Error.Message
	if answer.Error.Message == "" {
		message = "the console answered " + response.Status
		if response.StatusCode/100 == 3 {
			message += ", and a redirect is not followed; check --console-url"
		}
	}
	if id := response.Header.Get("X-Request-Id"); id != "" {
		message += " (request " + id + ")"
	}
	return errors.New(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, strings.ReplaceAll(message, c.key, "[key]")))
}
