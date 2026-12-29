// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/services/ansible/jobnames"
)

// notGiven are the names in the code that gives an Ansible job its environment which are not variables of
// the job: the ends of the names ANSIBLE_GALAXY_SERVER_<NAME>_<SETTING>, and a setting in the output of
// ansible-config.
var notGiven = []string{"API_VERSION", "AUTH_URL", "CLIENT_ID", "CLIENT_SECRET", "DEFAULT_REMOTE_USER", "PASSWORD", "TIMEOUT", "TOKEN", "URL", "USERNAME", "VALIDATE_CERTS"}

// Every environment variable the platform gives an Ansible job is on the list a credential type is held to
// (#991, D5). The code that gives them names each in a string, so this reads those: a new one that is not
// on the list fails here, and is added to core/services/ansible/jobnames.
func TestTheListKnowsEveryVariableOfAJob(t *testing.T) {
	repository := filepath.Join("..", "..", "..", "..")
	name := regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)
	seen := map[string]bool{}
	for pattern, functions := range map[string][]string{
		"backend/internal/executor/ansibleexec/*.go":                          nil,
		"backend/internal/executor/identity/*.go":                             nil,
		"backend/internal/executor/mirror.go":                                 nil,
		"backend/internal/api/v2/handlers/runner_agent_identity.go":           {"workloadIdentityEnv", "ansibleWorkloadIdentityEnv"},
		"backend/internal/api/v2/handlers/runner_agent.go":                    {"getAnsibleJobArtifacts"},
		"backend/internal/api/v2/handlers/runner_agent_machine_credential.go": {"openBuiltInCredentials"},
		// What the OpenTofu executor refuses for its Git configuration is refused for a job as well.
		"backend/internal/executor/tofuexec/managed_invocation.go": {"gitConfigurationVariable"},
		"core/services/ansible/gcp_credential.go":                  nil,
	} {
		files, err := filepath.Glob(filepath.Join(repository, pattern))
		if err != nil || len(files) == 0 {
			t.Fatalf("reading %s: %d files, %v", pattern, len(files), err)
		}
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			found := 0
			for _, declaration := range file.Decls {
				function, isFunction := declaration.(*ast.FuncDecl)
				if functions != nil && (!isFunction || !slices.Contains(functions, function.Name.Name)) {
					continue
				}
				found++
				ast.Inspect(declaration, func(node ast.Node) bool {
					literal, ok := node.(*ast.BasicLit)
					if !ok || literal.Kind != token.STRING {
						return true
					}
					text, err := strconv.Unquote(literal.Value)
					if err != nil {
						t.Fatal(err)
					}
					// A name without an underscore counts only as the start of an assignment.
					text, _, assigned := strings.Cut(text, "=")
					if !name.MatchString(text) || strings.ToUpper(text) != text || (!assigned && !strings.Contains(text, "_")) {
						return true
					}
					seen[text] = true
					if !jobnames.Known(text) && !slices.Contains(notGiven, text) {
						t.Errorf("%s names %s, which core/services/ansible/jobnames does not know", filepath.Base(path), text)
					}
					return true
				})
			}
			if functions != nil && found != len(functions) {
				t.Errorf("%s has %d of the functions %v", path, found, functions)
			}
		}
	}
	for _, name := range []string{"KRB5CCNAME", "AZURE_FEDERATED_TOKEN", "VAULT_TOKEN", "AWS_ACCESS_KEY_ID", "VMWARE_USER", "PIP_INDEX_URL", "STACKWEAVER_HOST_KEY_POLICY"} {
		if !seen[name] {
			t.Errorf("the test did not find %s: it is not looking where a job gets its variables", name)
		}
	}
}
