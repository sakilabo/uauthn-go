package uauthncaddy

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestCaddyfileMatcherName(t *testing.T) {
	adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
	for _, tc := range []struct {
		token string
		name  string
		paths []string
	}{
		{"@share_a", "share_a", []string{"/share/a", "/share/a/*"}},
		{"/plain/*", "", []string{"/plain/*"}},
		{"", "", nil},
	} {
		t.Run(tc.token, func(t *testing.T) {
			input := fmt.Sprintf(":8080 {\n\t@share_a path /share/a /share/a/*\n\tuauthn %s {\n\t\tprefix /login\n\t}\n}\n", tc.token)
			data, _, err := adapter.Adapt([]byte(input), nil)
			if err != nil {
				t.Fatal(err)
			}
			var cfg struct {
				Apps struct{ HTTP caddyhttp.App }
			}
			if err := json.Unmarshal(data, &cfg); err != nil {
				t.Fatal(err)
			}
			routes := cfg.Apps.HTTP.Servers["srv0"].Routes
			if len(routes) != 1 || len(routes[0].HandlersRaw) != 1 {
				t.Fatalf("unexpected routes: %s", data)
			}
			var h Handler
			if err := json.Unmarshal(routes[0].HandlersRaw[0], &h); err != nil {
				t.Fatal(err)
			}
			if h.MatcherName != tc.name || h.Prefix != "/login" {
				t.Fatalf("matcher name %q, prefix %q", h.MatcherName, h.Prefix)
			}
			var paths []string
			if sets := routes[0].MatcherSetsRaw; len(sets) > 0 {
				if err := json.Unmarshal(sets[0]["path"], &paths); err != nil {
					t.Fatal(err)
				}
			}
			if !slices.Equal(paths, tc.paths) {
				t.Fatalf("paths %v, want %v", paths, tc.paths)
			}
		})
	}
}
