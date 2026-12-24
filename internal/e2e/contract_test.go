package e2e

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

type route struct {
	method, path string
	public       bool // no session needed
}

var (
	pathLine     = regexp.MustCompile(`^  (/\S+):$`)
	methodLine   = regexp.MustCompile(`^    (get|post|put|patch|delete):$`)
	securityLine = regexp.MustCompile(`^      security: (.*)$`)
)

// contractRoutes reads the operations of the OpenAPI document that need a session, so that a
// route added there is covered by the access tests. The module has no YAML parser.
func contractRoutes(t *testing.T) (common, admin []route) {
	t.Helper()
	data, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var all []route
	path := ""
	for line := range strings.Lines(string(data)) {
		line = strings.TrimRight(line, "\r\n")
		if line == "components:" {
			break
		}
		if m := pathLine.FindStringSubmatch(line); m != nil {
			path = m[1]
		} else if m := methodLine.FindStringSubmatch(line); m != nil {
			all = append(all, route{method: strings.ToUpper(m[1]), path: path})
		} else if m := securityLine.FindStringSubmatch(line); m != nil {
			all[len(all)-1].public = m[1] == "[]"
		}
	}
	for _, r := range all {
		switch {
		case r.public:
		case strings.HasPrefix(r.path, "/v1/admin/"):
			admin = append(admin, r)
		default:
			common = append(common, r)
		}
	}
	if len(common) < 28 || len(admin) < 11 {
		t.Fatalf("only %d common and %d administrative operations read from the contract", len(common), len(admin))
	}
	return common, admin
}

// fill replaces the path parameters.
func (r route) fill(id, document string) string {
	return strings.NewReplacer("{id}", id, "{document_id}", document, "{index}", "0").Replace(r.path)
}

// body is a valid request for the routes that read it before the credentials.
func (r route) body() any {
	switch r.path {
	case "/v1/auth/mfa/enroll/start":
		return obj{"password": "password"}
	case "/v1/auth/mfa/enroll/confirm":
		return obj{"enrollment_id": "00000000-0000-4000-8000-000000000000", "code": "000000"}
	}
	return nil
}
