package skill

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// machineOf describes a machine for a test: one home directory, with the
// given directories under it and the given environment variables.
func machineOf(t *testing.T, env map[string]string, underHome ...string) Env {
	t.Helper()
	home := t.TempDir()
	for _, d := range underHome {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return Env{Home: home, Getenv: func(k string) string { return env[k] }}
}

func embedded(t *testing.T, path string) string {
	t.Helper()
	b, err := Read(path)
	if err != nil {
		t.Fatalf("Read(%q): %v", path, err)
	}
	return string(b)
}

// frontmatter reads the flat `key: value` header of SKILL.md.
func frontmatter(t *testing.T, src string) map[string]string {
	t.Helper()
	lines := strings.Split(src, "\n")
	if lines[0] != "---" {
		t.Fatalf("SKILL.md does not start with frontmatter: %q", lines[0])
	}
	out := map[string]string{}
	for _, line := range lines[1:] {
		if line == "---" {
			return out
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			t.Fatalf("frontmatter line %q is not key: value", line)
		}
		out[k] = strings.TrimSpace(v)
	}
	t.Fatal("the frontmatter is never closed")
	return nil
}

// The Agent Skills specification: a name that matches its directory, a
// description of at most 1024 characters, only the fields every agent
// accepts, and a body that stays readable in one load.
func TestTheSkillMeetsTheAgentSkillsSpecification(t *testing.T) {
	src := embedded(t, "SKILL.md")
	fm := frontmatter(t, src)

	if fm["name"] != Name || !regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`).MatchString(Name) || len(Name) > 64 {
		t.Errorf("name: %q (the skill is installed into a directory named %q)", fm["name"], Name)
	}
	for key := range fm {
		switch key {
		case "name", "description", "license", "compatibility", "metadata", "allowed-tools":
		default:
			t.Errorf("frontmatter field %q is not one an arbitrary agent accepts", key)
		}
	}
	desc := []rune(fm["description"])
	if len(desc) == 0 || len(desc) > 1024 {
		t.Errorf("description has %d characters, want 1..1024", len(desc))
	}
	if !strings.Contains(fm["description"], "frpdeck") ||
		!(strings.Contains(fm["description"], "当用户") || strings.Contains(fm["description"], "Use when")) {
		t.Errorf("description says neither what it is for nor when: %q", fm["description"])
	}
	if body := strings.Split(src, "\n---\n")[1]; len(strings.Split(body, "\n")) >= 500 {
		t.Errorf("the body has %d lines, want fewer than 500", len(strings.Split(body, "\n")))
	}
}

// A pointer to a file that is not there is a dead end for the agent; a file
// no pointer names is never read.
func TestEveryReferenceFileIsPointedAtAndEveryPointerResolves(t *testing.T) {
	skillFile := embedded(t, "SKILL.md")
	for _, f := range Files() {
		if f != "SKILL.md" && !strings.Contains(skillFile, f) {
			t.Errorf("%s is not pointed at from SKILL.md", f)
		}
	}
	pointer := regexp.MustCompile("`(references/[^`]+)`")
	for _, f := range Files() {
		for _, m := range pointer.FindAllStringSubmatch(embedded(t, f), -1) {
			if _, err := Read(m[1]); err != nil {
				t.Errorf("%s points at %s, which is not a file of the skill", f, m[1])
			}
		}
	}
}

func TestReadGivesFilesOfTheSkillOnly(t *testing.T) {
	skillFile, err := Read("SKILL.md")
	if err != nil || len(skillFile) == 0 {
		t.Fatalf("Read(SKILL.md): %v, %d bytes", err, len(skillFile))
	}
	byHand, _ := Read("")
	if string(byHand) != string(skillFile) {
		t.Error(`Read("") and Read("SKILL.md") give different files`)
	}
	if len(Files()) < 3 || Files()[0] != "SKILL.md" {
		t.Errorf("Files(): %v, want SKILL.md first and the references after it", Files())
	}
	for _, f := range Files() {
		if _, err := Read(f); err != nil {
			t.Errorf("Read(%q): %v", f, err)
		}
	}
	for _, outside := range []string{"skill.go", "../cli/cli.go", "/etc/passwd", "references", "references/nope.md", ".."} {
		if b, err := Read(outside); err == nil {
			t.Errorf("Read(%q) gave %d bytes of a file that is not the skill's", outside, len(b))
		}
	}
}

func TestDescriptionIsTheOneInTheFrontmatter(t *testing.T) {
	if want := frontmatter(t, embedded(t, "SKILL.md"))["description"]; Description() != want {
		t.Errorf("Description(): %q, want the frontmatter's %q", Description(), want)
	}
}

func TestInstallWritesTheSkillAsItIsEmbeddedAndThenLeavesItAlone(t *testing.T) {
	e := machineOf(t, nil)
	targets, err := Targets(e, "", filepath.Join(e.Home, "skills"))
	if err != nil || len(targets) != 1 {
		t.Fatalf("Targets by dir: %v, %v", targets, err)
	}
	target := targets[0]

	r, err := Install(target, false)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if r.Status != "installed" || strings.Join(r.Changed, ",") != strings.Join(Files(), ",") {
		t.Errorf("first install: status %q, changed %v", r.Status, r.Changed)
	}
	for _, f := range Files() {
		want, _ := Read(f)
		got, err := os.ReadFile(filepath.Join(target.Dir, Name, f))
		if err != nil || string(got) != string(want) {
			t.Errorf("%s was not installed as embedded: %v", f, err)
		}
	}
	if r.SkillFile != filepath.Join(target.Dir, Name, "SKILL.md") {
		t.Errorf("SkillFile: %q", r.SkillFile)
	}

	r, err = Install(target, false)
	if err != nil || r.Status != "unchanged" || len(r.Changed) != 0 {
		t.Errorf("second install: status %q, changed %v, err %v; want it to change nothing", r.Status, r.Changed, err)
	}
}

func TestInstallRefusesToOverwriteADifferentFileUntilForced(t *testing.T) {
	e := machineOf(t, nil)
	targets, err := Targets(e, "", filepath.Join(e.Home, "skills"))
	if err != nil {
		t.Fatal(err)
	}
	target := targets[0]
	if _, err := Install(target, false); err != nil {
		t.Fatal(err)
	}
	skillFile := filepath.Join(target.Dir, Name, "SKILL.md")
	mine := filepath.Join(target.Dir, Name, "my-notes.md")
	for path, content := range map[string]string{skillFile: "edited by hand", mine: "mine"} {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Check says the same without writing, so a caller can survey every
	// directory before it writes into any.
	var different *DifferentError
	err = Check(target)
	if !errors.As(err, &different) || strings.Join(different.Files, ",") != "SKILL.md" {
		t.Errorf("Check: %v, want a DifferentError naming SKILL.md", err)
	}
	_, err = Install(target, false)
	if !errors.As(err, &different) || strings.Join(different.Files, ",") != "SKILL.md" {
		t.Fatalf("without --force: %v, want a DifferentError naming SKILL.md", err)
	}
	if got, _ := os.ReadFile(skillFile); string(got) != "edited by hand" {
		t.Error("the refused install overwrote the file anyway")
	}

	r, err := Install(target, true)
	if err != nil || r.Status != "updated" || strings.Join(r.Changed, ",") != "SKILL.md" {
		t.Fatalf("with --force: status %q, changed %v, err %v", r.Status, r.Changed, err)
	}
	want, _ := Read("SKILL.md")
	if got, _ := os.ReadFile(skillFile); string(got) != string(want) {
		t.Error("--force did not restore SKILL.md to the embedded one")
	}
	if got, _ := os.ReadFile(mine); string(got) != "mine" {
		t.Error("--force removed a file that is not part of the skill")
	}
}

// The directories come from the agents' own documentation, as collected by
// the `skills` CLI (github.com/vercel-labs/skills, src/agents/definitions.ts).
func TestEachAgentGetsTheDirectoryItLoadsSkillsFrom(t *testing.T) {
	for _, tc := range []struct{ key, underHome, env, want string }{
		{"claude", ".claude", "", "~/.claude/skills"},
		{"claude", ".claude", "CLAUDE_CONFIG_DIR", "$CLAUDE_CONFIG_DIR/skills"},
		{"codex", ".codex", "", "~/.agents/skills"},
		{"gemini", ".gemini", "", "~/.gemini/skills"},
		{"cursor", ".cursor", "", "~/.cursor/skills"},
		{"copilot", ".copilot", "", "~/.copilot/skills"},
		{"opencode", ".config/opencode", "", "~/.config/opencode/skills"},
		{"opencode", ".config/opencode", "XDG_CONFIG_HOME", "$XDG_CONFIG_HOME/opencode/skills"},
		{"goose", ".config/goose", "", "~/.config/goose/skills"},
		{"amp", ".config/amp", "", "~/.config/agents/skills"},
		{"crush", ".config/crush", "", "~/.config/crush/skills"},
		{"windsurf", ".codeium/windsurf", "", "~/.codeium/windsurf/skills"},
		{"kiro", ".kiro", "", "~/.kiro/skills"},
		{"qoder", ".qoder", "", "~/.qoder/skills"},
		{"trae", ".trae", "", "~/.trae/skills"},
		{"qwen", ".qwen", "", "~/.qwen/skills"},
		{"droid", ".factory", "", "~/.factory/skills"},
		{"cline", ".cline", "", "~/.agents/skills"},
		{"kimi", ".kimi-code", "", "~/.agents/skills"},
	} {
		t.Run(tc.key+" "+tc.want, func(t *testing.T) {
			env := map[string]string{}
			if tc.env != "" {
				env[tc.env] = t.TempDir()
			}
			e := machineOf(t, env, tc.underHome)
			targets, err := Targets(e, tc.key, "")
			if err != nil || len(targets) != 1 {
				t.Fatalf("Targets(%q): %v, %v", tc.key, targets, err)
			}
			want := strings.ReplaceAll(tc.want, "~", e.Home)
			for k, v := range env {
				want = strings.ReplaceAll(want, "$"+k, v)
			}
			if targets[0].Dir != want || targets[0].Agent.Key != tc.key {
				t.Errorf("dir: %q, want %q", targets[0].Dir, want)
			}
			// What the guide shows for the agent is the directory it gets.
			for _, a := range Info(e, "test")["agents"].([]map[string]any) {
				if a["key"] == tc.key && (a["dir"] != tc.want || a["installed"] != true) {
					t.Errorf("the guide says %v for %s, want dir %q and installed", a, tc.key, tc.want)
				}
			}
		})
	}
}

// Every agent of the table is reachable by its own marker, and says how it
// picks a new skill up.
func TestEveryAgentOfTheTableIsDetectedByItsMarkerAndHasAHint(t *testing.T) {
	seen := map[string]bool{}
	for _, a := range Agents() {
		if seen[a.Key] {
			t.Errorf("agent %q is in the table twice", a.Key)
		}
		seen[a.Key] = true
		markers := a.Markers
		if len(markers) == 0 {
			markers = []string{strings.TrimPrefix(a.Dir, "~/")}
		}
		e := machineOf(t, nil, markers...)
		if !a.Installed(e) {
			t.Errorf("%s is not detected with %v under the home directory", a.Key, markers)
		}
		if a.Hint == "" || a.Name == "" || a.ProjectDir == "" || !strings.HasPrefix(a.Dir, "~/") {
			t.Errorf("%s: incomplete entry %+v", a.Key, a)
		}
		if _, err := Targets(e, a.Key, ""); err != nil {
			t.Errorf("Targets(%q): %v", a.Key, err)
		}
	}
}

// Without a choice, every agent that is on the machine gets the skill, and a
// directory two agents share is written once.
func TestWithoutAChoiceEveryAgentOnTheMachineIsChosenOnce(t *testing.T) {
	e := machineOf(t, nil, ".claude", ".codex", ".gemini", ".cline", ".cursor")
	targets, err := Targets(e, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, target := range targets {
		dirs = append(dirs, strings.TrimPrefix(target.Dir, e.Home))
	}
	if want := "~/.claude/skills|~/.agents/skills|~/.gemini/skills|~/.cursor/skills"; strings.Join(dirs, "|") != strings.ReplaceAll(want, "~", "") {
		t.Errorf("targets: %v, want %s (Codex and Cline share ~/.agents/skills)", dirs, want)
	}
}

func TestNothingToInstallToIsAnErrorThatSaysSo(t *testing.T) {
	e := machineOf(t, nil)
	_, err := Targets(e, "", "")
	if err == nil || !strings.Contains(err.Error(), "--agent") || !strings.Contains(err.Error(), "claude") || !strings.Contains(err.Error(), "--dir") {
		t.Errorf("no agent on the machine: %v, want an error that names --agent with a key and --dir", err)
	}
	var different *DifferentError
	if errors.As(err, &different) {
		t.Error("the error is confused with a refused overwrite")
	}
}

func TestATargetThatCannotBeResolvedIsAnError(t *testing.T) {
	e := machineOf(t, nil, ".claude")
	for name, call := range map[string]func() ([]Target, error){
		"an unknown agent":   func() ([]Target, error) { return Targets(e, "claude-code", "") },
		"an agent and a dir": func() ([]Target, error) { return Targets(e, "claude", "/tmp/skills") },
		"no home directory":  func() ([]Target, error) { return Targets(Env{Getenv: e.Getenv}, "claude", "") },
		"an environment home that is not an absolute path": func() ([]Target, error) {
			return Targets(Env{Home: e.Home, Getenv: func(string) string { return "relative" }}, "claude", "")
		},
	} {
		if targets, err := call(); err == nil || len(targets) != 0 {
			t.Errorf("%s: targets %v, err %v", name, targets, err)
		}
	}
}

// A relative --dir is taken from where the command runs, as a person reads it.
func TestADirectoryByHandMayBeRelative(t *testing.T) {
	cwd := t.TempDir()
	old, _ := os.Getwd()
	if err := os.Chdir(cwd); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })

	targets, err := Targets(machineOf(t, nil), "", ".claude/skills")
	if err != nil || len(targets) != 1 || targets[0].Dir != filepath.Join(cwd, ".claude/skills") || targets[0].Agent.Key != "" {
		t.Fatalf("relative dir: %v, %v", targets, err)
	}
}

// The skill's REST reference lists the routes the server registers, and no others.
func TestTheRestRoutesInTheSkillAreTheOnesTheServerRegisters(t *testing.T) {
	src, err := os.ReadFile("../web/server.go")
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]bool{}
	for _, m := range regexp.MustCompile(`HandleFunc\("([A-Z]+ /api/[^"]+)"`).FindAllStringSubmatch(string(src), -1) {
		registered[m[1]] = true
	}
	// The table is the catalog; the prose around it may name a route again.
	var table strings.Builder
	for _, line := range strings.Split(embedded(t, "references/rest-api.md"), "\n") {
		if strings.HasPrefix(line, "| ") {
			table.WriteString(line + "\n")
		}
	}
	documented := map[string]bool{}
	for _, m := range regexp.MustCompile("`(GET|POST|PUT|DELETE) (/api/v1/[^`? ]+)").FindAllStringSubmatch(table.String(), -1) {
		if documented[m[1]+" "+m[2]] {
			t.Errorf("%s %s is documented twice", m[1], m[2])
		}
		documented[m[1]+" "+m[2]] = true
	}
	for route := range registered {
		if !documented[route] {
			t.Errorf("the server registers %s, the skill's REST reference does not", route)
		}
	}
	for route := range documented {
		if !registered[route] {
			t.Errorf("the skill's REST reference names %s, which the server does not register", route)
		}
	}
	if len(registered) < 40 {
		t.Errorf("only %d routes found in server.go; the pattern no longer matches", len(registered))
	}
}

// The skill quotes messages so an agent can recognise them; a message that
// was reworded in the code would turn those rows into dead ends.
func TestEveryMessageTheSkillQuotesIsOneTheBinaryStillPrints(t *testing.T) {
	var code strings.Builder
	err := filepath.WalkDir("..", func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := os.ReadFile(path)
		code.Write(src)
		code.WriteByte('\n')
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	quoted := []string{"no authentication method available"} // the one English message, named here
	for _, f := range Files() {
		for _, m := range regexp.MustCompile("`([^`\n]+)`").FindAllStringSubmatch(embedded(t, f), -1) {
			if strings.ContainsFunc(m[1], func(r rune) bool { return r >= 0x4e00 && r <= 0x9fff }) {
				quoted = append(quoted, m[1])
			}
		}
	}
	if len(quoted) < 12 {
		t.Fatalf("only %d quoted messages found; the extraction no longer works", len(quoted))
	}
	for _, q := range quoted {
		if !strings.Contains(code.String(), q) {
			t.Errorf("the skill quotes %q, which no longer appears in the binary's sources", q)
		}
	}
}

func TestInstallResultSaysTheAgentAndItsHint(t *testing.T) {
	e := machineOf(t, nil, ".claude")
	targets, err := Targets(e, "claude", "")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Install(targets[0], false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Agent != "claude" || r.AgentName != "Claude Code" || r.Hint != targets[0].Agent.Hint || r.Dir != targets[0].Dir {
		t.Errorf("result: %+v", r)
	}
	byHand, err := Targets(e, "", filepath.Join(e.Home, "skills"))
	if err != nil {
		t.Fatal(err)
	}
	r, err = Install(byHand[0], false)
	if err != nil || r.Agent != "" || r.Hint != "" {
		t.Errorf("a directory chosen by hand has no agent to name: %+v, %v", r, err)
	}
}
