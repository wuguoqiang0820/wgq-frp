package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"frpdeck/internal/app"
	"frpdeck/internal/deploy"
	"frpdeck/internal/frp"
	"frpdeck/internal/skill"
	"frpdeck/internal/sshx"
	"frpdeck/internal/store"
)

// names lists the commands of a schema envelope, or of part of one.
func names(t *testing.T, env map[string]any) []string {
	t.Helper()
	var out []string
	for _, c := range list(field(t, env, "data", "commands")) {
		out = append(out, field(t, c.(map[string]any), "command").(string))
	}
	return out
}

// A filter on `frpdeck schema` narrows it to the commands the words begin,
// so reading one command's entry does not cost the whole catalog.
func TestSchemaNarrowsToTheCommandsItIsAskedFor(t *testing.T) {
	run := newCLI(t)
	code, env := run.json(t, "schema", "server", "deploy")
	got := names(t, env)
	if code != ExitOK || len(got) != 1 || got[0] != "server deploy" {
		t.Errorf("schema server deploy: exit %d, commands %v", code, got)
	}
	// Words that several commands begin with give all of them.
	code, env = run.json(t, "schema", "client", "proxy")
	if got = names(t, env); code != ExitOK || strings.Join(got, "|") != "client proxy add <client>|client proxy rm <client> <proxy-name>" {
		t.Errorf("schema client proxy: exit %d, commands %v", code, got)
	}
	// A word inside a command's argument does not match: the filter is about
	// leading words.
	code, env = run.json(t, "schema", "deploy")
	if code != ExitNotFound || env["ok"] != false {
		t.Errorf("schema deploy: exit %d, %v", code, env)
	}
	code, env = run.json(t, "schema", "server", "depoly")
	if code != ExitNotFound || env["ok"] != false || !strings.Contains(field(t, env, "error").(string), "schema --json") {
		t.Errorf("a misspelt filter: exit %d, %v", code, env)
	}
	// Without a filter the schema is whole, and keeps what is not a command.
	code, env = run.json(t, "schema")
	if code != ExitOK || field(t, env, "data", "exitCodes") == nil || field(t, env, "data", "sshAuth") == nil ||
		field(t, env, "data", "skill") == nil || len(names(t, env)) < 40 {
		t.Errorf("schema: exit %d, %d commands", code, len(names(t, env)))
	}
}

func TestTheSchemaAndTheHelpPointAtTheSkill(t *testing.T) {
	run := newCLI(t)
	code, env := run.json(t, "schema")
	if code != ExitOK {
		t.Fatalf("schema: exit %d", code)
	}
	info, _ := field(t, env, "data", "skill").(map[string]any)
	if info["name"] != skill.Name || info["description"] != skill.Description() || info["version"] != Version {
		t.Errorf("schema.skill: name %v, description %q, version %v", info["name"], info["description"], info["version"])
	}
	if got := strings.Join(listOfStrings(t, info["files"]), ","); got != strings.Join(skill.Files(), ",") {
		t.Errorf("schema.skill.files: %s", got)
	}
	for key, want := range map[string]string{"install": "frpdeck skill install", "read": "frpdeck skill show", "guide": "frpdeck skill"} {
		if !strings.Contains(field(t, info, key).(string), want) {
			t.Errorf("schema.skill.%s does not say %q: %v", key, want, info[key])
		}
	}
	var listed strings.Builder
	for _, a := range list(info["agents"]) {
		m := a.(map[string]any)
		listed.WriteString(field(t, m, "key").(string) + " " + field(t, m, "dir").(string) + "\n")
	}
	for _, a := range skill.Agents() {
		if !strings.Contains(listed.String(), a.Key+" "+a.Dir+"\n") {
			t.Errorf("schema.skill.agens does not list %s at %s", a.Key, a.Dir)
		}
	}
	// The commands a filter finds.
	code, env = run.json(t, "schema", "skill")
	if code != ExitOK || strings.Join(names(t, env), "|") != "skill|skill install|skill show [file]" {
		t.Errorf("schema skill: exit %d, commands %v", code, names(t, env))
	}
	// And the help a person reads.
	code, out, _ := run()
	for _, want := range []string{"frpdeck skill install", "frpdeck skill show", "SKILL.md"} {
		if code != ExitOK || !strings.Contains(out, want) {
			t.Errorf("the root help does not mention %q:\n%s", want, out)
		}
	}
}

func listOfStrings(t *testing.T, v any) []string {
	t.Helper()
	var out []string
	for _, s := range list(v) {
		out = append(out, s.(string))
	}
	return out
}

func installs(t *testing.T, env map[string]any) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, i := range list(field(t, env, "data", "installs")) {
		out = append(out, i.(map[string]any))
	}
	return out
}

func TestSkillInstallReportsWhereTheSkillWent(t *testing.T) {
	run := newCLI(t)
	dir := filepath.Join(t.TempDir(), "skills")
	embeddedSkill, _ := skill.Read("SKILL.md")

	code, env := run.json(t, "skill", "install", "--dir", dir)
	got := installs(t, env)
	if code != ExitOK || len(got) != 1 || got[0]["status"] != "installed" || got[0]["agent"] != nil {
		t.Fatalf("install --dir: exit %d, %v", code, env)
	}
	skillFile := filepath.Join(dir, skill.Name, "SKILL.md")
	if got[0]["skillFile"] != skillFile || got[0]["dir"] != dir {
		t.Errorf("install --dir reports %v", got[0])
	}
	if b, err := os.ReadFile(skillFile); err != nil || string(b) != string(embeddedSkill) {
		t.Errorf("SKILL.md was not installed as embedded: %v", err)
	}
	for _, f := range skill.Files() {
		if _, err := os.Stat(filepath.Join(dir, skill.Name, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}

	// Again: the same files are left as they are.
	code, env = run.json(t, "skill", "install", "--dir", dir)
	if got = installs(t, env); code != ExitOK || got[0]["status"] != "unchanged" || len(list(got[0]["changed"])) != 0 {
		t.Errorf("a second install: exit %d, %v", code, got[0])
	}

	// A file edited by hand is not overwritten without --force.
	if err := os.WriteFile(skillFile, []byte("edited by hand"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, env = run.json(t, "skill", "install", "--dir", dir)
	if code != ExitConflict || env["code"] != float64(ExitConflict) || strings.Join(listOfStrings(t, field(t, env, "details", "differing")), ",") != "SKILL.md" {
		t.Errorf("a differing file: exit %d, %v", code, env)
	}
	if b, _ := os.ReadFile(skillFile); string(b) != "edited by hand" {
		t.Error("the refused install overwrote the file")
	}
	code, env = run.json(t, "skill", "install", "--dir", dir, "--force")
	if got = installs(t, env); code != ExitOK || got[0]["status"] != "updated" {
		t.Errorf("install --force: exit %d, %v", code, got[0])
	}
	if b, _ := os.ReadFile(skillFile); string(b) != string(embeddedSkill) {
		t.Error("--force did not restore SKILL.md")
	}

	// For an agent: its directory, and how it picks the skill up.
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	code, env = run.json(t, "skill", "install", "--agent", "claude")
	want := filepath.Join(home, ".claude", "skills", skill.Name, "SKILL.md")
	if got = installs(t, env); code != ExitOK || len(got) != 1 || got[0]["agent"] != "claude" || got[0]["skillFile"] != want || got[0]["hint"] == "" {
		t.Errorf("install --agent claude: exit %d, %v", code, got)
	}
	if _, err := os.Stat(want); err != nil {
		t.Errorf("%s: %v", want, err)
	}
	// Without a choice: every agent on the machine, which is this one.
	code, env = run.json(t, "skill", "install")
	if got = installs(t, env); code != ExitOK || len(got) != 1 || got[0]["skillFile"] != want {
		t.Errorf("install for every agent: exit %d, %v", code, got)
	}

	// For a person.
	code, out, errOut := run("skill", "install", "--agent", "claude")
	if code != ExitOK || errOut != "" || !strings.Contains(out, want) || !strings.Contains(out, "Claude Code") || !strings.Contains(out, "/frpdeck") {
		t.Errorf("install for a person: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}

	// Nothing to install into, or an agent that is not known.
	t.Setenv("HOME", t.TempDir())
	code, env = run.json(t, "skill", "install")
	if code != ExitUsage || !strings.Contains(field(t, env, "error").(string), "--agent") {
		t.Errorf("no agent on the machine: exit %d, %v", code, env)
	}
	code, env = run.json(t, "skill", "install", "--agent", "nope")
	if code != ExitUsage || !strings.Contains(field(t, env, "error").(string), "claude") {
		t.Errorf("an unknown agent: exit %d, %v", code, env)
	}
	code, _, errOut = run("skill", "install", "--agent", "nope")
	if code != ExitUsage || !strings.Contains(errOut, "可用") {
		t.Errorf("an unknown agent, for a person: exit %d, stderr %q", code, errOut)
	}
}

// One directory that would be refused stops the whole install, before any is
// written: an install for every agent on the machine leaves them all as they
// were.
func TestASkillInstallRefusedForOneAgentWritesIntoNone(t *testing.T) {
	run := newCLI(t)
	home := t.TempDir()
	for _, marker := range []string{".claude", ".codex"} {
		if err := os.MkdirAll(filepath.Join(home, marker), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	if code, env := run.json(t, "skill", "install"); code != ExitOK || len(installs(t, env)) != 2 {
		t.Fatalf("first install: exit %d, %v", code, env)
	}
	// Claude Code lacks a file, which an install would write; Codex has one
	// edited by hand, which it would refuse to.
	claudeFile := filepath.Join(home, ".claude", "skills", skill.Name, "references", "tunnels.md")
	codexFile := filepath.Join(home, ".agents", "skills", skill.Name, "SKILL.md")
	if err := os.Remove(claudeFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(codexFile, []byte("edited by hand"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, env := run.json(t, "skill", "install")
	if code != ExitConflict || field(t, env, "details", "dir") != filepath.Join(home, ".agents", "skills") {
		t.Errorf("second install: exit %d, %v", code, env)
	}
	if _, err := os.Stat(claudeFile); !os.IsNotExist(err) {
		t.Error("the refused install wrote into another agent's directory")
	}
	code, env = run.json(t, "skill", "install", "--force")
	got := installs(t, env)
	if code != ExitOK || len(got) != 2 || got[0]["status"] != "installed" || got[1]["status"] != "updated" {
		t.Errorf("install --force: exit %d, %v", code, got)
	}
	if b, _ := os.ReadFile(claudeFile); len(b) == 0 {
		t.Error("install --force did not restore the missing file")
	}
}

func TestSkillShowPrintsTheSkill(t *testing.T) {
	run := newCLI(t)
	for _, f := range append([]string{""}, skill.Files()...) {
		want, _ := skill.Read(f)
		args := []string{"skill", "show"}
		if f != "" {
			args = append(args, f)
		}
		if code, out, errOut := run(args...); code != ExitOK || errOut != "" || out != string(want) {
			t.Errorf("%s: exit %d, %d bytes of stdout, %d of stderr", strings.Join(args, " "), code, len(out), len(errOut))
		}
	}
	// In JSON the file travels with its name.
	code, env := run.json(t, "skill", "show", "references/tunnels.md")
	want, _ := skill.Read("references/tunnels.md")
	if code != ExitOK || field(t, env, "data", "file") != "references/tunnels.md" || field(t, env, "data", "content") != string(want) ||
		field(t, env, "data", "name") != skill.Name || field(t, env, "data", "version") != Version {
		t.Errorf("skill show --json: exit %d, %d bytes of content", code, len(field(t, env, "data", "content").(string)))
	}
	code, env = run.json(t, "skill", "show")
	if code != ExitOK || field(t, env, "data", "file") != "SKILL.md" {
		t.Errorf("skill show --json: exit %d, file %v", code, field(t, env, "data", "file"))
	}
	// Only the skill's own files come out.
	for _, outside := range []string{"../web/server.go", "skill.go"} {
		if code, _ := run.json(t, "skill", "show", outside); code != ExitNotFound {
			t.Errorf("skill show %s: exit %d, want %d", outside, code, ExitNotFound)
		}
	}
	if code, out, _ := run("skill", "show", "references/nope.md"); code != ExitNotFound || out != "" {
		t.Errorf("a file that is not the skill's: exit %d, stdout %q", code, out)
	}
}

func TestSkillAloneIsTheGuide(t *testing.T) {
	run := newCLI(t)
	code, out, errOut := run("skill")
	if code != ExitOK || errOut != "" {
		t.Fatalf("skill: exit %d\nstderr:\n%s", code, errOut)
	}
	for _, want := range []string{"frpdeck skill install", "frpdeck skill show", "--agent", "--dir", "--force", "references/tunnels.md", "SKILL.md"} {
		if !strings.Contains(out, want) {
			t.Errorf("the guide does not say %q:\n%s", want, out)
		}
	}
	for _, a := range skill.Agents() {
		if !strings.Contains(out, a.Key+" ") || !strings.Contains(out, a.Dir) || !strings.Contains(out, a.ProjectDir) {
			t.Errorf("the guide does not list %s with %s and %s", a.Key, a.Dir, a.ProjectDir)
		}
	}
	// The guide names the agents a bare `skill install` would find, and only
	// those.
	t.Setenv("HOME", t.TempDir())
	for _, variable := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(variable, "")
	}
	if err := os.MkdirAll(filepath.Join(os.Getenv("HOME"), ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, out, _ = run("skill")
	if marked := linesWith(out, "← 本机已安装"); code != ExitOK || len(marked) != 1 || !strings.HasPrefix(marked[0], "  claude ") {
		t.Errorf("on a machine with Claude Code alone, the guide marks %d agents:\n%s", len(marked), out)
	}
	// What the guide says an agent may use is what it gets.
	code, env := run.json(t, "skill")
	info, _ := field(t, env, "data", "agents").([]any)
	if code != ExitOK || field(t, env, "data", "name") != skill.Name || len(info) != len(skill.Agents()) {
		t.Fatalf("skill --json: exit %d, %d agents", code, len(info))
	}
	for _, a := range list(info) {
		m := a.(map[string]any)
		if want := field(t, m, "key") == "claude"; field(t, m, "installed") != want {
			t.Errorf("%v is installed: %v", field(t, m, "key"), field(t, m, "installed"))
		}
	}
	if code, _, errOut := run("skill", "remove"); code != ExitUsage || !strings.Contains(errOut, "install") || !strings.Contains(errOut, "show") {
		t.Errorf("skill remove: exit %d, stderr %q", code, errOut)
	}
}

// commandNames lists the command lines a schema entry stands for: a
// placeholder for an argument is not part of the name, and a choice such as
// <start|stop> is one line per alternative.
func commandNames(cmd string) []string {
	names := []string{""}
	for _, tok := range strings.Fields(cmd) {
		switch {
		case strings.HasPrefix(tok, "<") && strings.HasSuffix(tok, ">") && strings.Contains(tok, "|"):
			var next []string
			for _, n := range names {
				for _, alt := range strings.Split(strings.Trim(tok, "<>"), "|") {
					next = append(next, strings.TrimSpace(n+" "+alt))
				}
			}
			names = next
		case strings.HasPrefix(tok, "<"), strings.HasPrefix(tok, "["):
			// an argument
		default:
			for i := range names {
				names[i] = strings.TrimSpace(names[i] + " " + tok)
			}
		}
	}
	return names
}

// codeSpans lists what the document sets in backticks, line by line.
func codeSpans(doc string) []string {
	var out []string
	for _, line := range strings.Split(doc, "\n") {
		parts := strings.Split(line, "`")
		for i := 1; i < len(parts); i += 2 {
			out = append(out, parts[i])
		}
	}
	return out
}

// commandWords reads the words of a command from a code span: those from the
// start up to the first flag or ellipsis, with a <placeholder> seen through.
// It reports false for a span that does not begin with the binary or with one
// of the words a command line starts with.
func commandWords(span string) ([]string, bool) {
	rest, withBinary := strings.CutPrefix(span, "frpdeck ")
	if !withBinary {
		switch {
		case strings.HasPrefix(span, "server "), strings.HasPrefix(span, "client "),
			strings.HasPrefix(span, "auth "), strings.HasPrefix(span, "settings "):
			rest = span
		default:
			return nil, false
		}
	}
	var words []string
	for _, tok := range strings.Fields(rest) {
		if strings.HasPrefix(tok, "<") && strings.HasSuffix(tok, ">") {
			continue // an argument
		}
		if !plainWord(tok) {
			break // a flag, an ellipsis, a path: the command is said
		}
		words = append(words, tok)
	}
	return words, true
}

// plainWord says whether tok is a word of a command rather than an argument.
func plainWord(tok string) bool {
	for i, r := range tok {
		if r >= 'a' && r <= 'z' || r == '-' && i > 0 {
			continue
		}
		return false
	}
	return tok != ""
}

// flagAliases are the flags a command takes under either of two names.
var flagAliases = map[string]string{"--key-file": "--ssh-key-file", "--key-pass": "--ssh-key-pass"}

// docs checks what a document says about the CLI against the schema: the
// commands it names, and whether they take the flags written with them.
type docs struct {
	// commands lists, by each command line the schema stands for, the flags it
	// takes, the global ones included.
	commands map[string]map[string]bool
	anywhere map[string]bool // a flag at least one command takes
}

func newDocs() *docs {
	global := map[string]bool{"--json": true, "--home": true}
	d := &docs{commands: map[string]map[string]bool{}, anywhere: map[string]bool{}}
	for _, c := range commandSchema()["commands"].([]map[string]any) {
		flags := map[string]bool{}
		for name := range global {
			flags[name] = true
		}
		if listed, ok := c["flags"].([]flagSpec); ok {
			for _, f := range listed {
				flags[f.Name] = true
				for a, b := range flagAliases {
					if b == f.Name {
						flags[a] = true // the other name of the same flag
					}
					if a == f.Name {
						flags[b] = true
					}
				}
			}
		}
		for flag := range flags {
			d.anywhere[flag] = true
		}
		for _, name := range commandNames(c["command"].(string)) {
			d.commands[name] = flags
		}
	}
	return d
}

// command says which command a code span names. isCommand is false for a span
// that does not begin with the binary or with one of the words a command line
// starts with. ok is false for a span that reads as a command and names none,
// or a schema filter that begins no command.
func (d *docs) command(span string) (command string, isCommand, ok bool) {
	words, isCommand := commandWords(span)
	if !isCommand {
		return "", false, true
	}
	// The words a command line starts with: serve, schema, server, client...
	// `help` is the root help, which the schema does not list.
	if len(words) == 0 || words[0] != "help" && !d.begins(words[:1]) {
		return "", true, false
	}
	if words[0] == "schema" && len(words) > 1 {
		return "schema", true, schemaFilterFinds(words[1:])
	}
	prefix, ok := d.commandLeads(words)
	return strings.Join(prefix, " "), true, ok
}

// begins says whether a command of the schema starts with these words.
func (d *docs) begins(prefix []string) bool {
	needle := strings.Join(prefix, " ")
	for c := range d.commands {
		if c == needle || strings.HasPrefix(c, needle+" ") {
			return true
		}
	}
	return false
}

// commandLeads says whether the words of a command line lead into the schema,
// and gives the words that are the command. Each word continues the command,
// or follows a whole one as an argument. An argument before a subcommand
// (`client local local-dev sync`) passes only when the word after it continues
// the command, so that a misspelt subcommand at the end (`client local synce`)
// does not. A command of one word that has subcommands takes no argument,
// `schema` excepted: its words are any command's.
func (d *docs) commandLeads(words []string) ([]string, bool) {
	var walk func(prefix []string, i int) ([]string, bool)
	walk = func(prefix []string, i int) ([]string, bool) {
		if i == len(words) {
			return prefix, d.begins(prefix) // whole, or a group of commands
		}
		if d.begins(append(slices.Clone(prefix), words[i])) {
			return walk(append(prefix, words[i]), i+1)
		}
		// A whole command: what follows are arguments. Of one word, only
		// `schema` is whole here.
		if d.commands[strings.Join(prefix, " ")] != nil && (len(prefix) > 1 || words[0] == "schema") {
			return prefix, true
		}
		// An argument before a subcommand.
		if i+1 < len(words) && d.begins(append(slices.Clone(prefix), words[i+1])) {
			return walk(append(prefix, words[i+1]), i+2)
		}
		return prefix, false
	}
	return walk(nil, 0)
}

// schemaFilterFinds says whether `frpdeck schema <words>` has a command to
// show.
func schemaFilterFinds(words []string) bool {
	var out strings.Builder
	old := stdout
	stdout = &out
	defer func() { stdout = old }()
	return cmdSchema(GlobalOpts{JSON: true}, words) == ExitOK
}

// flagName is a flag as it is written: --name, lowercase, hyphenated.
var flagName = regexp.MustCompile(`^--[a-z][a-z0-9-]*$`)

// flagsIn lists the flags a code span names, as --name or --name=value.
func flagsIn(span string) []string {
	var out []string
	for _, tok := range strings.Fields(span) {
		tok = strings.Trim(tok, "[],")
		if name, _, _ := strings.Cut(tok, "="); flagName.MatchString(name) {
			out = append(out, name)
		}
	}
	return out
}

// takes says whether a command takes the flag; a group of commands, when one
// of them does.
func (d *docs) takes(command, flag string) bool {
	if d.commands[command][flag] {
		return true
	}
	for name, flags := range d.commands {
		if strings.HasPrefix(name, command+" ") && flags[flag] {
			return true
		}
	}
	return false
}

// check reads the commands of a document from its code spans. A command must
// exist and take the flags written with it; a flag named on its own must be
// one some command takes. It counts the commands and flags it has read.
func (d *docs) check(place, doc string, problems *[]string) (commands, flags int) {
	for _, span := range codeSpans(doc) {
		command, isCommand, ok := d.command(span)
		if !ok {
			*problems = append(*problems, fmt.Sprintf("%s names `%s`, which the binary does not have", place, span))
			continue
		}
		if isCommand {
			commands++
		}
		for _, flag := range flagsIn(span) {
			flags++
			switch {
			case isCommand && !d.takes(command, flag):
				*problems = append(*problems, fmt.Sprintf("%s: `%s` does not take `%s`", place, span, flag))
			case !isCommand && strings.HasPrefix(span, "--") && !d.anywhere[flag]:
				*problems = append(*problems, fmt.Sprintf("%s names `%s`, which no command takes", place, flag))
			}
		}
	}
	return commands, flags
}

// Every command the skill names is one the binary has, and takes the flags
// written with it: a renamed command or flag would leave the agent typing
// into a wall.
func TestTheSkillNamesOnlyCommandsAndFlagsThatExist(t *testing.T) {
	d := newDocs()
	var problems []string
	var commands, flags int
	for _, f := range skill.Files() {
		doc, _ := skill.Read(f)
		c, n := d.check(f, string(doc), &problems)
		commands, flags = commands+c, flags+n
	}
	for _, p := range problems {
		t.Error(p)
	}
	if commands < 60 || flags < 50 {
		t.Errorf("read %d commands and %d flags from the skill; the extraction no longer works", commands, flags)
	}
}

// readmeCommandLines lists the command lines the README shows in fenced
// blocks, from "frpdeck" on: those run as ./bin/frpdeck, with whatever
// environment stands in front of it, and those run as frpdeck. A line that
// continues with a backslash is one command.
func readmeCommandLines(readme string) []string {
	var out []string
	inFront := regexp.MustCompile(`^(?:[A-Z_]+=\S* )*`) // what may stand before the binary
	// commandFrom gives the command a line runs, when it runs one.
	commandFrom := func(line string) (string, bool) {
		for _, start := range []string{"./bin/frpdeck ", "frpdeck "} {
			i := strings.Index(line, start)
			// Only the binary is run here: `go build -o ./bin/frpdeck` names a file.
			if i < 0 || len(inFront.FindString(line[:i])) != i || start == "frpdeck " && i > 0 {
				continue
			}
			return strings.TrimSpace(line[i+len(start)-len("frpdeck "):]), true
		}
		return "", false
	}
	// whole strips a continuation and a redirection from the end of a line.
	whole := func(line string) string {
		return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(strings.TrimSuffix(line, "\\")), ">"))
	}
	var continued string
	for _, line := range strings.Split(readme, "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0]) // without a comment
		if continued != "" {
			line = continued + " " + line
		} else if command, ok := commandFrom(line); !ok {
			continue
		} else {
			line = command
		}
		if strings.HasSuffix(line, "\\") {
			continued = strings.TrimSuffix(line, "\\")
			continue
		}
		out = append(out, whole(line))
		continued = ""
	}
	return out
}

// The README is read in place of the guide: its commands and the flags it
// writes with them, the agents it names with their directories, and the files
// of the skill are the binary's.
func TestTheReadmeAgreesWithTheBinary(t *testing.T) {
	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := string(raw)
	start := strings.Index(readme, "## Agent Skill")
	if start < 0 {
		t.Fatal("the README has no Agent Skill section")
	}
	section := readme[start:]

	byKey := map[string]skill.Agent{}
	for _, a := range skill.Agents() {
		byKey[a.Key] = a
	}
	strip := func(s string) string { return strings.Trim(strings.TrimSpace(s), "`") }
	var agents, files int
	for _, line := range strings.Split(section, "\n") {
		cells := strings.Split(line, "|")
		switch {
		case len(cells) == 6 && strings.HasPrefix(cells[2], " `") && strings.HasPrefix(cells[3], " `") && strings.HasPrefix(cells[4], " `"):
			// | Name | `key` | `~/.dir` | `.project/dir` |
			name, key, dir, projectDir := strings.TrimSpace(cells[1]), strip(cells[2]), strip(cells[3]), strip(cells[4])
			a, known := byKey[key]
			if !known || a.Name != name || a.Dir != dir || a.ProjectDir != projectDir {
				t.Errorf("README row %s | %s | %s | %s differs from the agent (%s, %s, %s, %s; known %v)",
					name, key, dir, projectDir, a.Key, a.Name, a.Dir, a.ProjectDir, known)
			}
			agents++
		case len(cells) == 4 && strings.HasPrefix(cells[1], " `references/"):
			file := strip(cells[1])
			if !slices.Contains(skill.Files(), file) {
				t.Errorf("README names %s, which is not a file of the skill", file)
			}
			files++
		}
	}
	if agents != len(skill.Agents()) || files != len(skill.Files())-1 {
		t.Errorf("the README documents %d of %d agents and %d of %d reference files", agents, len(skill.Agents()), files, len(skill.Files())-1)
	}

	// Every command the README shows or names, with the flags written with it.
	d := newDocs()
	var problems []string
	commands, flags := d.check("README", readme, &problems)
	for _, line := range readmeCommandLines(readme) {
		c, n := d.check("README", "`"+line+"`", &problems)
		commands, flags = commands+c, flags+n
	}
	for _, p := range problems {
		t.Error(p)
	}
	if commands < 70 || flags < 60 {
		t.Errorf("read %d commands and %d flags from the README; the extraction no longer works", commands, flags)
	}
}

// jsonNames gathers the names a value is emitted under, struct by struct.
func jsonNames(values ...any) map[string]bool {
	out := map[string]bool{}
	var walk func(rt reflect.Type)
	walk = func(rt reflect.Type) {
		switch rt.Kind() {
		case reflect.Ptr, reflect.Slice, reflect.Array:
			walk(rt.Elem())
		case reflect.Struct:
			for i := 0; i < rt.NumField(); i++ {
				f := rt.Field(i)
				if name := strings.Split(f.Tag.Get("json"), ",")[0]; name != "" && name != "-" {
					out[name] = true
				}
				walk(f.Type)
			}
		}
	}
	for _, v := range values {
		walk(reflect.TypeOf(v))
	}
	return out
}

// Every field the skill names is one the binary emits, so a renamed field
// shows up here and not as an agent reading nothing.
func TestTheSkillNamesOnlyFieldsThatExist(t *testing.T) {
	known := jsonNames(
		deploy.ServerResult{}, deploy.ServerRequest{}, deploy.ServerScan{}, deploy.ScanConflict{},
		app.NodeOverview{}, app.NodeView{}, app.NodeCredentials{}, app.ClientView{}, app.ProxyInput{}, app.VisitorInput{},
		frp.RunnerStatus{}, frp.ClientProxyStatus{}, frp.ProxyInfo{}, deploy.LocalServiceStatus{}, store.Settings{}, sshx.KeyInfo{},
	)
	// The envelope, and names that are keys of a map a command builds rather than of a struct.
	for _, name := range []string{"ok", "data", "error", "code", "details", "scan", "hasSystemd", "jobId", "info"} {
		known[name] = true
	}
	camel := regexp.MustCompile(`^[a-z]+([A-Z][A-Za-z0-9]*)+$`)
	dotted := regexp.MustCompile(`^([a-zA-Z]+)(\.[a-zA-Z]+)+$`)
	set := regexp.MustCompile("^`([a-zA-Z.]+): (?:true|false|running|online)`$")
	// A dotted span that is the name of a file rather than a path into JSON.
	fileName := map[string]bool{"token": true, "toml": true, "md": true, "pem": true, "log": true, "service": true, "sh": true, "json": true, "txt": true}
	var checked int
	for _, f := range skill.Files() {
		doc, _ := skill.Read(f)
		for _, m := range regexp.MustCompile("`([^`\n]+)`").FindAllStringSubmatch(string(doc), -1) {
			span := m[1]
			path := span
			if s := set.FindStringSubmatch(m[0]); s != nil {
				path = s[1]
			} else if !camel.MatchString(span) && !dotted.MatchString(span) {
				continue
			}
			segments := strings.Split(path, ".")
			if dotted.MatchString(path) && fileName[segments[len(segments)-1]] {
				continue
			}
			checked++
			for _, segment := range segments {
				if !known[segment] {
					t.Errorf("%s names %q, and the binary emits no %q", f, span, segment)
				}
			}
		}
	}
	if checked < 60 {
		t.Errorf("only %d fields found in the skill; the extraction no longer works", checked)
	}
}

// linesWith lists the lines of text that contain part.
func linesWith(text, part string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, part) {
			out = append(out, line)
		}
	}
	return out
}
