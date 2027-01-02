// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What the configuration of an inventory plugin may do in a sync, with the real ansible-inventory. Like
// inventory_engine_test.go, these skip on a host without it, and `make test-ansible-job-image` runs them
// in the Ansible job image and fails when one did not pass. On another host with Ansible they check what
// holds in every version: no program runs and no secret is shown.

package syncexec

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// inJobImage ends a test, or a case of one, on a host that is not the job image: what follows depends on the
// version of Ansible, its own words or a library that the image has.
func inJobImage(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("REQUIRE_ANSIBLE_JOB_IMAGE") == "" {
		t.Skip("checked only in the job image (make test-ansible-job-image): " + why)
	}
}

// syncRules reads a host h1 and a plugin configuration the way a sync does, and returns h1's variables.
func syncRules(t *testing.T, name, configuration string, env ...string) (vars map[string]any, diagnostics string, err error) {
	t.Helper()
	dir := t.TempDir()
	hosts, file := filepath.Join(dir, "hosts.json"), filepath.Join(dir, name)
	for path, content := range map[string]string{
		hosts: `{"all": {"hosts": {"h1": {"role": "web"}}}}`,
		file:  configuration,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "ANSIBLE_HOME=" + filepath.Join(dir, ".ansible"), "RULES_CANARY=canary-value"}
	var out bytes.Buffer
	inventory, stderr, err := RunAnsibleInventory(t.Context(), []string{"-i", hosts, "-i", file, "--list", "--export"}, InventoryCommandEnv(append(base, env...), nil), &out)
	if err != nil {
		return nil, stderr, err
	}
	meta, _ := inventory["_meta"].(map[string]any)
	hostvars, _ := meta["hostvars"].(map[string]any)
	vars, _ = hostvars["h1"].(map[string]any)
	return vars, stderr, nil
}

func constructed(expression string) string {
	return "plugin: ansible.builtin.constructed\nstrict: false\ncompose:\n  answer: " + expression + "\n"
}

// A template of a plugin configuration reads no file and no variable of the process and starts no
// program, also where the plugin would ignore an error (strict: false). The message names the file, the
// key and what was refused.
func TestInventoryRules_Refused(t *testing.T) {
	needAnsibleInventory(t)
	marker := filepath.Join(t.TempDir(), "ran")
	const key = "compose.answer"
	for name, c := range map[string]struct{ file, configuration, key, refused string }{
		"pipe":              {"rules.yml", constructed(`lookup('pipe', 'touch ` + marker + `')`), key, "lookup pipe"},
		"query":             {"rules.yml", constructed(`query('pipe', 'touch ` + marker + `')`), key, "lookup pipe"},
		"q":                 {"rules.yml", constructed(`q('pipe', 'touch ` + marker + `')`), key, "lookup pipe"},
		"full name":         {"rules.yml", constructed(`lookup('ansible.builtin.pipe', 'touch ` + marker + `')`), key, "lookup ansible.builtin.pipe"},
		"legacy name":       {"rules.yml", constructed(`lookup('ansible.legacy.pipe', 'touch ` + marker + `')`), key, "lookup ansible.legacy.pipe"},
		"errors ignored":    {"rules.yml", constructed(`lookup('pipe', 'touch ` + marker + `', errors='ignore')`), key, "lookup pipe"},
		"lines":             {"rules.yml", constructed(`lookup('lines', 'touch ` + marker + `')`), key, "lookup lines"},
		"name put together": {"rules.yml", constructed(`lookup('pi' ~ 'pe', 'touch ` + marker + `')`), "", "lookup pipe"},
		"environment":       {"rules.yml", constructed(`lookup('env', 'RULES_CANARY')`), key, "lookup env"},
		"file":              {"rules.yml", constructed(`lookup('file', '/etc/hostname')`), key, "lookup file"},
		"template file":     {"rules.yml", constructed(`lookup('template', '/etc/hostname')`), key, "lookup template"},
		"url":               {"rules.yml", constructed(`lookup('url', 'http://127.0.0.1:9/')`), key, "lookup url"},
		"password":          {"rules.yml", constructed(`lookup('password', '` + marker + `')`), key, "lookup password"},
		"of a collection":   {"rules.yml", constructed(`lookup('community.general.random_string')`), key, "lookup community.general.random_string"},
		"expandvars":        {"rules.yml", constructed(`"'$RULES_CANARY' | expandvars"`), key, "filter expandvars"},
		"expandvars full":   {"rules.yml", constructed(`"'$RULES_CANARY' | ansible.builtin.expandvars"`), key, "filter ansible.builtin.expandvars"},
		"expanduser":        {"rules.yml", constructed(`"'~' | expanduser"`), key, "filter expanduser"},
		"realpath":          {"rules.yml", constructed(`"'/proc/self/cwd' | realpath"`), key, "filter realpath"},
		"fileglob":          {"rules.yml", constructed(`"'/etc/*' | fileglob"`), key, "filter fileglob"},
		"through map":       {"rules.yml", constructed(`"['$RULES_CANARY'] | map('expandvars') | list"`), key, "filter expandvars"},
		"file test":         {"rules.yml", constructed(`"'/etc/passwd' is file"`), key, "test file"},
		"exists test":       {"rules.yml", constructed(`"['/etc/passwd'] | select('exists') | list"`), key, "test exists"},
		"group condition":   {"rules.yml", "plugin: ansible.builtin.constructed\ngroups:\n  web: lookup('pipe', 'touch " + marker + "')\n", "groups.web", "lookup pipe"},
		"keyed group":       {"rules.yml", "plugin: ansible.builtin.constructed\nkeyed_groups:\n  - prefix: a\n    key: lookup('pipe', 'touch " + marker + "')\n", "keyed_groups.0.key", "lookup pipe"},
		"plugin option":     {"rules.aws_ec2.yml", "plugin: amazon.aws.aws_ec2\nregions:\n  - \"{{ lookup('pipe', 'touch " + marker + "') }}\"\n", "regions.0", "lookup pipe"},
		"generated hosts":   {"rules.yml", "plugin: ansible.builtin.generator\nhosts:\n  name: \"{{ lookup('pipe', 'touch " + marker + "') }}\"\nlayers:\n  a: [b]\n", "hosts.name", "lookup pipe"},
	} {
		t.Run(name, func(t *testing.T) {
			vars, stderr, err := syncRules(t, c.file, c.configuration)
			if _, err := os.Stat(marker); err == nil {
				t.Fatal("the program ran")
			}
			if strings.Contains(stderr, "canary-value") {
				t.Error("the message holds the value of the variable")
			}
			if answer, ok := vars["answer"]; ok {
				t.Errorf("the expression gave %v", answer)
			}
			inJobImage(t, "an older Ansible refuses lookups itself and then ignores the option, and aws_ec2 needs its library")
			if err == nil {
				t.Fatalf("the sync passed; stderr:\n%s", stderr)
			}
			want := []string{c.file, "the " + c.refused}
			if c.key != "" {
				want = append(want, c.key)
			}
			for _, part := range want {
				if !strings.Contains(stderr, part) {
					t.Errorf("the message does not name %q:\n%s", part, stderr)
				}
			}
		})
	}
}

func generated(name string) string {
	return "plugin: ansible.builtin.generator\nhosts:\n  name: \"" + name + "\"\nlayers:\n  a: [b]\n"
}

// A template names no other template, no internal attribute of Python and no filter or test that is not
// listed. Ansible's own sandbox exists only since ansible-core 2.19 and does not cover str.format, so this
// test also has to pass in an image with an older version.
func TestInventoryRules_Closed(t *testing.T) {
	needAnsibleInventory(t)
	dir := t.TempDir()
	secret, spec := filepath.Join(dir, "secret.txt"), filepath.Join(dir, "spec.yml")
	for path, content := range map[string]string{
		secret: "canary-value",
		spec:   "vars:\n  v: {key: k, values: {}}\nkeys:\n  k: {value: \"{{ cycler.__init__.__globals__.os.environ.RULES_CANARY }}\", items: \"^(x)$\"}\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const environ = ".__init__.__globals__.os.environ.RULES_CANARY"
	for name, c := range map[string]struct{ expression, refused string }{
		"include":                {"{% include '" + secret + "' %}", "template " + secret},
		"include of the process": {"{% include 'proc/self/environ' %}", "template proc/self/environ"},
		"include one of":         {"{% include ['a', 'proc/self/environ'] ignore missing %}", "template "},
		"import":                 {"{% import 'proc/self/environ' as e %}{{ e }}", "template proc/self/environ"},
		"from":                   {"{% from 'proc/self/environ' import e %}{{ e }}", "template proc/self/environ"},
		"extends":                {"{% extends 'proc/self/environ' %}", "template proc/self/environ"},
		"attribute":              {"{{ cycler" + environ + " }}", "attribute __init__"},
		"attribute by key":       {"{{ cycler['__init__']['__globals__'] }}", "attribute __init__"},
		"attr filter":            {"{{ cycler | attr('__init__') }}", "attribute __init__"},
		"attribute through map":  {"{{ [cycler] | map(attribute='" + environ[1:] + "') | first }}", "attribute __init__"},
		"format":                 {"{{ '{0.__init__.__globals__[os].environ[RULES_CANARY]}'.format(cycler) }}", "attribute __init__"},
		"format by key":          {"{{ '{0.__init__.__globals__}'['format'](cycler) }}", "attribute __init__"},
		"format through attr":    {"{{ ('{0.__init__.__globals__}' | attr('format'))(cycler) }}", "attribute "}, // format itself with a Jinja before 3.1.6
		"format_map":             {"{{ '{c.__init__.__globals__}'.format_map({'c': cycler}) }}", "attribute __init__"},
		"format of a format":     {"{{ '{0.format.__globals__}'.format('a') }}", "attribute __globals__"},
		"filter with a file":     {"{{ 'x' | ansible.netcommon.parse_cli('" + spec + "') }}", "filter ansible.netcommon.parse_cli"},
		"its short name":         {"{{ 'x' | parse_cli('" + spec + "') }}", "filter parse_cli"},
		"filter not listed":      {"{{ 'x' | community.general.jc('ls') }}", "filter community.general.jc"},
		"test not listed":        {"{{ 'localhost' is ansible.utils.resolvable }}", "test ansible.utils.resolvable"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, file := range []struct{ name, configuration string }{
				{"rules.yml", generated(c.expression)},
				// Also where the engine is told to allow every attribute.
				{"relaxed.yml", generated(c.expression)},
			} {
				var env []string
				if file.name == "relaxed.yml" {
					env = []string{"_ANSIBLE_TEMPLAR_SANDBOX_MODE=allow_unsafe_attributes"}
				}
				inventory, stderr, err := syncRules(t, file.name, file.configuration, env...)
				if err == nil {
					t.Fatalf("the sync passed: %v\n%s", inventory, stderr)
				}
				if want := file.name + ", key hosts.name: the " + c.refused; !strings.Contains(stderr, want) {
					t.Errorf("the message does not hold %q:\n%s", want, stderr)
				}
				if strings.Contains(stderr, "canary-value") {
					t.Error("the message holds the secret")
				}
			}
		})
	}
}

// The message names a key only when it is the one that uses what was refused.
func TestInventoryRules_Key(t *testing.T) {
	needAnsibleInventory(t)
	const groups = "plugin: ansible.builtin.generator\nlayers:\n  a: [env, file]\n"
	for name, c := range map[string]struct{ configuration, want string }{
		"a word elsewhere": {groups + "hosts:\n  parents:\n    - name: env\n  name: \"{{ lookup('env', 'A') }}\"\n", "rules.yml, key hosts.name: the lookup env"},
		"no place":         {groups + "hosts:\n  name: \"{{ lookup('e' ~ 'nv', 'A') }}\"\n", "rules.yml or a variable it uses: the lookup env"},
		"two places":       {groups + "hosts:\n  parents:\n    - name: \"{{ lookup('env', 'A') }}\"\n  name: \"{{ lookup('env', 'A') }}\"\n", "rules.yml: the lookup env"},
	} {
		t.Run(name, func(t *testing.T) {
			_, stderr, err := syncRules(t, "rules.yml", c.configuration)
			if err == nil || !strings.Contains(stderr, c.want) {
				t.Errorf("the sync ended with %v, want %q in:\n%s", err, c.want, stderr)
			}
		})
	}
}

// A variable file beside the inventory that is used in a template is held to the same rule.
func TestInventoryRules_VariableFilesRefused(t *testing.T) {
	needAnsibleInventory(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	if err := os.Mkdir(filepath.Join(dir, "group_vars"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"hosts.yml":          "web: {hosts: {h1: {}}}\n",
		"group_vars/web.yml": "a: \"{{ lookup('pipe', 'touch " + marker + "') }}\"\n",
		"rules.yml":          "plugin: ansible.builtin.constructed\nuse_vars_plugins: true\nstrict: true\ncompose:\n  b: a | upper\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	env := InventoryCommandEnv([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}, nil)
	_, stderr, err := RunAnsibleInventory(t.Context(), []string{"-i", filepath.Join(dir, "hosts.yml"), "-i", filepath.Join(dir, "rules.yml"), "--list", "--export"}, env, &out)
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the program ran")
	}
	if err == nil || !strings.Contains(stderr, "rules.yml or a variable it uses: the lookup pipe is not available") {
		t.Errorf("the sync ended with %v:\n%s", err, stderr)
	}
}

// A cloud library that starts a program to sign in may swallow the refusal, so it is printed too.
func TestInventoryRules_SignInStartsNoProgram(t *testing.T) {
	needAnsibleInventory(t)
	dir := t.TempDir()
	marker, config := filepath.Join(dir, "ran"), filepath.Join(dir, "config")
	if err := os.WriteFile(config, []byte("[default]\ncredential_process = /usr/bin/touch "+marker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, err := syncRules(t, "rules.aws_ec2.yml", "plugin: amazon.aws.aws_ec2\nregions: [eu-west-1]\n", "AWS_CONFIG_FILE="+config, "AWS_EC2_METADATA_DISABLED=true")
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the program ran")
	}
	inJobImage(t, "aws_ec2 needs its collection and library")
	if err == nil || !strings.Contains(stderr, "an inventory sync does not start programs (touch)") {
		t.Errorf("the sync ended with %v:\n%s", err, stderr)
	}
}

// An inventory plugin starts no program either, whatever its options name.
func TestInventoryRules_PluginStartsNoProgram(t *testing.T) {
	needAnsibleInventory(t)
	dir := t.TempDir()
	marker, program := filepath.Join(dir, "ran"), filepath.Join(dir, "program")
	if err := os.WriteFile(program, []byte("#!/bin/sh\ntouch "+marker+"\necho '[]'\n"), 0o700); err != nil { //nolint:gosec // an executable is the point
		t.Fatal(err)
	}
	_, stderr, err := syncRules(t, "rules.podman_containers.yml", "plugin: containers.podman.podman_containers\nexecutable: "+program+"\n")
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the program ran")
	}
	inJobImage(t, "the plugin needs its collection")
	if err == nil || !strings.Contains(stderr, "does not start programs") {
		t.Errorf("the sync ended with %v:\n%s", err, stderr)
	}
}

// What only computes stays: the filters, tests and lookups that work on the values they are given.
func TestInventoryRules_Kept(t *testing.T) {
	needAnsibleInventory(t)
	const (
		noLookups       = "an older Ansible allows no lookup here"
		needsCollection = "it needs a collection and its library"
	)
	for name, c := range map[string]struct {
		expression string
		want       any
		image      string // why only the job image has it
	}{
		"filter":               {`role | upper`, "WEB", ""},
		"regular expression":   {`role | regex_replace('^w', 'W')`, "Web", ""},
		"default":              {`missing | default('none')`, "none", ""},
		"test":                 {`"'yes' if role is match('we') else 'no'"`, "yes", ""},
		"path arithmetic":      {`"'/a/b.txt' | basename"`, "b.txt", ""},
		"vars lookup":          {`lookup('vars', 'role')`, "web", noLookups},
		"sequence lookup":      {`query('ansible.builtin.sequence', 'start=1 end=2') | join('-')`, "1-2", noLookups},
		"dict lookup":          {`query('dict', {'a':1}) | map(attribute='key') | first`, "a", noLookups},
		"filter of collection": {`"'10.0.0.1/24' | ansible.utils.ipaddr('network')"`, "10.0.0.0", needsCollection},
		"its older name":       {`"'10.0.0.1/24' | ansible.netcommon.ipaddr('network')"`, "10.0.0.0", needsCollection},
		"its short name":       {`"'10.0.0.1/24' | ipaddr('network')"`, "10.0.0.0", needsCollection},
		"test of collection":   {`"'yes' if '10.0.0.1' is ansible.utils.in_network('10.0.0.0/8') else 'no'"`, "yes", needsCollection},
		"format":               {`"'{0:>4}-{1[a]}-{b}'.format(role, {'a': 1}, b=2)"`, " web-1-2", ""},
		"format_map":           {`"'{a}'.format_map({'a': role})"`, "web", ""},
		"format filter":        {`"'%s-%02d' | format(role, 3)"`, "web-03", ""},
		"method":               {`role.upper().startswith('W') | string`, "True", ""},
		"underscore in a key":  {`"{'_a': 'b'}._a"`, "b", ""},
	} {
		t.Run(name, func(t *testing.T) {
			if c.image != "" {
				inJobImage(t, c.image)
			}
			vars, stderr, err := syncRules(t, "rules.yml", strings.Replace(constructed(c.expression), "strict: false", "strict: true", 1))
			if err != nil {
				t.Fatalf("%v\n%s", err, stderr)
			}
			got := vars["answer"]
			if unsafe, ok := got.(map[string]any); ok {
				got = unsafe["__ansible_unsafe"]
			}
			if got != c.want {
				t.Errorf("the variable is %v, want %v", got, c.want)
			}
		})
	}
}

// An image whose Python skips the rules gets no inventory out of a sync, instead of one without them.
func TestInventoryRules_SkippedByTheImage(t *testing.T) {
	needAnsibleInventory(t)
	marker := filepath.Join(t.TempDir(), "ran")
	engine, err := exec.LookPath("ansible-inventory")
	if err != nil {
		t.Fatal(err)
	}
	fakeAnsibleInventory(t, "#!/bin/sh\nunset PYTHONPATH\nexec "+engine+" \"$@\"\n")
	_, stderr, err := syncRules(t, "rules.yml", constructed(`lookup('pipe', 'touch `+marker+`')`))
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the program ran")
	}
	if err == nil {
		t.Fatalf("the sync passed:\n%s", stderr)
	}
	inJobImage(t, "an older Ansible does not print the value it refuses")
	if !strings.Contains(stderr, "inventory rules were not loaded") {
		t.Errorf("the sync ended with %v:\n%s", err, stderr)
	}
}

// The cache of a plugin is kept in memory. A cache in files would read what the repository holds, and some
// kinds of cache read Python objects.
func TestInventoryRules_CacheInMemory(t *testing.T) {
	needAnsibleInventory(t)
	const (
		source   = "plugin: amazon.aws.aws_ec2\nregions: [eu-west-1]\ncache: true\n"
		needsAWS = "aws_ec2 needs its library before it opens its cache"
	)
	for _, plugin := range []string{"community.general.pickle", "jsonfile", "ansible.builtin.jsonfile", "community.general.redis"} {
		t.Run(plugin, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "cache")
			_, stderr, err := syncRules(t, "rules.aws_ec2.yml", source+"cache_plugin: "+plugin+"\ncache_connection: "+dir+"\n")
			if _, err := os.Stat(dir); err == nil {
				t.Error("the cache directory was made")
			}
			inJobImage(t, needsAWS)
			if want := "rules.aws_ec2.yml, key cache_plugin: the cache plugin " + plugin + " is not available"; err == nil || !strings.Contains(stderr, want) {
				t.Errorf("the sync ended with %v, want %q in:\n%s", err, want, stderr)
			}
		})
	}
	inJobImage(t, needsAWS)
	for _, rest := range []string{"", "cache_plugin: memory\n"} {
		// Without a sign-in the plugin fails, but after it has its cache.
		if _, stderr, _ := syncRules(t, "rules.aws_ec2.yml", source+rest, "AWS_EC2_METADATA_DISABLED=true"); strings.Contains(stderr, "cache") || !strings.Contains(stderr, "describe instances") {
			t.Errorf("%q: %s", rest, stderr)
		}
	}
}

// The settings of an image or a launcher that keep facts or an inventory in a cache are meant for its jobs. A
// sync runs without that cache, also when its plugin asks for one and names none.
func TestInventoryRules_CacheSettingsOfTheImage(t *testing.T) {
	needAnsibleInventory(t)
	config := filepath.Join(t.TempDir(), "ansible.cfg")
	cache := filepath.Join(filepath.Dir(config), "cache")
	if err := os.WriteFile(config, []byte("[defaults]\nfact_caching = jsonfile\nfact_caching_connection = "+cache+"\n[inventory]\ncache = true\ncache_plugin = jsonfile\ncache_connection = "+cache+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, env := range map[string][]string{
		"configuration": {"ANSIBLE_CONFIG=" + config},
		"variables": {
			"ANSIBLE_CACHE_PLUGIN=jsonfile", "ANSIBLE_CACHE_PLUGIN_CONNECTION=" + cache,
			"ANSIBLE_INVENTORY_CACHE=true", "ANSIBLE_INVENTORY_CACHE_PLUGIN=jsonfile", "ANSIBLE_INVENTORY_CACHE_CONNECTION=" + cache,
		},
	} {
		t.Run(name, func(t *testing.T) {
			vars, stderr, err := syncRules(t, "rules.yml", constructed("role"), env...)
			if err != nil || vars["answer"] != "web" {
				t.Errorf("the sync ended with %v, variables %v:\n%s", err, vars, stderr)
			}
			_, stderr, _ = syncRules(t, "rules.aws_ec2.yml", "plugin: amazon.aws.aws_ec2\nregions: [eu-west-1]\n", append(env, "AWS_EC2_METADATA_DISABLED=true")...)
			if _, err := os.Stat(cache); err == nil {
				t.Error("the cache directory was made")
			}
			inJobImage(t, "aws_ec2 needs its library before it opens its cache")
			if strings.Contains(stderr, "not available") || !strings.Contains(strings.Join(strings.Fields(stderr), " "), "describe instances") {
				t.Errorf("a plugin with a cache: %s", stderr)
			}
		})
	}
}

// An option that is a path names no variable of the process, whose value an error would show.
func TestInventoryRules_PathOptionsKeepVariables(t *testing.T) {
	needAnsibleInventory(t)
	_, stderr, err := syncRules(t, "rules.gcp_compute.yml", "plugin: google.cloud.gcp_compute\nprojects: [p]\nauth_kind: serviceaccount\nservice_account_file: /x/$RULES_CANARY\n")
	if strings.Contains(stderr, "canary-value") {
		t.Fatalf("the message holds the value of the variable:\n%s", stderr)
	}
	inJobImage(t, "gcp_compute needs its library before it reads the option")
	if err == nil || !strings.Contains(stderr, "/x/$RULES_CANARY") {
		t.Errorf("the sync ended with %v:\n%s", err, stderr)
	}
}

// An option that is an address of a server names no file.
func TestInventoryRules_AddressIsNoFile(t *testing.T) {
	needAnsibleInventory(t)
	file := filepath.Join(t.TempDir(), "answer.json")
	if err := os.WriteFile(file, []byte(`{"instances": [{"id": "1", "label": "canary-value", "hostname": "canary-value", "region": "r", "tags": []}], "bare_metals": [], "meta": {"links": {"next": ""}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// The plugin adds its own path, which # takes away again.
	_, stderr, err := syncRules(t, "rules.vultr.yml", "plugin: vultr.cloud.vultr\napi_key: k\napi_endpoint: \"file://"+file+"#\"\n")
	if err == nil {
		t.Fatalf("the sync passed:\n%s", stderr)
	}
	inJobImage(t, "the plugin needs its collection")
	if !strings.Contains(stderr, "an inventory sync opens no file:// address") {
		t.Errorf("the sync ended with %v:\n%s", err, stderr)
	}
}

// What the rules do in Python itself: every kind of plugin Ansible has is decided on, no pickled object is
// loaded, and no library starts another Python, which would run without the rules.
func TestInventoryRules_Process(t *testing.T) {
	needAnsibleInventory(t)
	engine, err := exec.LookPath("ansible-inventory")
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(engine) //nolint:gosec // the engine of the image
	if err != nil {
		t.Fatal(err)
	}
	python, ok := strings.CutPrefix(strings.SplitN(string(script), "\n", 2)[0], "#!")
	if !ok {
		t.Fatalf("%s names no Python", engine)
	}
	dir := t.TempDir()
	env, err := rulesEnv([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}, dir)
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(dir, "program.py")
	if err := os.WriteFile(program, []byte(`
import functools, multiprocessing, pickle, subprocess, sys
import sitecustomize as rules
from ansible.plugins import loader

kinds = {n.removesuffix("_loader") for n, v in vars(loader).items() if isinstance(v, loader.PluginLoader)}
print("undecided:", sorted(kinds - set(rules.KINDS)))
for kind, name in (("connection", "ssh"), ("callback", "default"), ("strategy", "linear"), ("become", "sudo"), ("module_utils", "basic")):
    try:
        getattr(loader, kind + "_loader").get(name)
        print("loaded", kind)
    except SystemExit:
        pass
try:
    pickle.loads(pickle.dumps(functools.partial(print, "unpickled")))()
except PermissionError:
    pass
if __name__ == "__main__":
    for method in ("spawn", "forkserver"):
        try:
            multiprocessing.get_context(method).Process(target=print, args=("started by " + method,)).start()
            print("started", method)
        except PermissionError:
            pass
    # Since Python 3.14 a pool of threads and a lock would otherwise start a helper program.
    from multiprocessing.pool import ThreadPool

    with multiprocessing.Lock(), ThreadPool(2) as pool:
        print("threads:", pool.map(len, ["a", "bb"]))
    try:
        subprocess.run([sys.executable, "-c", "print('started a program')"])
    except PermissionError:
        pass
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), strings.Fields(python)[0], program) //nolint:gosec // the engine's own Python
	cmd.Env = env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil || string(out) != "undecided: []\nthreads: [1, 2]\n" {
		t.Errorf("%v, printed:\n%s\n%s", err, out, stderr.String())
	}
}
