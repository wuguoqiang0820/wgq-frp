package deploy

import (
	"strings"
	"testing"

	"frpdeck/internal/store"
)

func TestValidationAndScriptSafety(t *testing.T) {
	if err := validateInstallDir("/opt/frpdeck-frps"); err != nil {
		t.Fatalf("valid dir rejected: %v", err)
	}
	for _, bad := range []string{"", "relative/dir", "/", "/opt", "/etc", "/opt/a\nExecStart=/bin/sh", "/opt/has space"} {
		if err := validateInstallDir(bad); err == nil {
			t.Errorf("expected error for bad installDir %q", bad)
		}
	}
	for _, bad := range []string{"", "-frps", "frps;rm -rf /", "frps@bad"} {
		if err := validateServiceName(bad); err == nil {
			t.Errorf("expected error for bad serviceName %q", bad)
		}
	}
	if err := validateServiceName("frps-prod_1"); err != nil {
		t.Errorf("valid serviceName rejected: %v", err)
	}
	if got := curlQuote(`admin:p"a\ss` + "\n"); got != `"admin:p\"a\\ss"` {
		t.Errorf("curlQuote = %q", got)
	}

	// RenderInstallScript must sanitize newlines in client name and omit built-in adminPort.
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := st.Encrypt("tok123")
	c := &store.Client{
		ID:         "cli_test",
		Name:       "my-client\nrm -rf /",
		ServerAddr: "1.2.3.4",
		ServerPort: 7000,
		Token:      tok,
		AdminPort:  44556,
		AdminUser:  "frpdeck",
	}
	script, err := RenderInstallScript(st, c, "https://mirror.example/{url}")
	if err != nil {
		t.Fatalf("RenderInstallScript: %v", err)
	}
	if strings.Contains(script, "\nrm -rf /") {
		t.Fatalf("newline injection not sanitized in install script:\n%s", script)
	}
	if strings.Contains(script, "44556") {
		t.Fatalf("built-in adminPort leaked into standalone install script")
	}
}
