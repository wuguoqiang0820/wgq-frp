// Package skill holds frpdeck's Agent Skill and puts it where an AI agent
// loads its skills from.
//
// The skill is SKILL.md together with the reference files it points at. It is
// embedded in the binary, so it always documents the CLI it ships with:
// `frpdeck skill show` prints it, and `frpdeck skill install` writes it into
// an agent's skills directory.
package skill

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Name is the skill's name. The Agent Skills specification wants it to be the
// name of the directory the skill is installed in.
const Name = "frpdeck"

// FS is the skill directory: SKILL.md and the references it points at.
//
//go:embed SKILL.md references
var FS embed.FS

// Env is what the install reads from the machine: the user's home directory
// and the environment variables that move an agent's directories.
type Env struct {
	Home   string
	Getenv func(string) string
}

// MachineEnv is the machine frpdeck runs on.
func MachineEnv() Env {
	home, _ := os.UserHomeDir()
	return Env{Home: home, Getenv: os.Getenv}
}

// Agent is an AI agent that loads Agent Skills from a directory of its own.
//
// The directories are the agents' own, as collected by the `skills` CLI
// (github.com/vercel-labs/skills, src/agents/definitions.ts, v1.11.0) and,
// for Claude Code and Codex, their documentation. Linux only, like frpdeck.
type Agent struct {
	Key  string // what --agent takes
	Name string // what it is called
	// Dir is where the agent loads personal skills from: under "~" (the home
	// directory), or under "$VARIABLE" once AltEnv is set.
	Dir, AltDir, AltEnv string
	// ProjectDir is the same inside a repository, relative to its root.
	ProjectDir string
	// Markers are directories under the home directory whose presence says the
	// agent is installed; MarkerEnv an environment variable that says so too.
	Markers   []string
	MarkerEnv string
	// Hint says how the agent picks a newly installed skill up.
	Hint string
}

const (
	hotReload = "重新打开会话后按技能名 frpdeck 调用；没出现时重启该 Agent"
	// Claude Code watches its skills directories, and Codex detects a newly
	// installed skill: both pick one up without a new session.
	claudeHint = "当前会话即可使用：对话里输入 /frpdeck，或直接提需求；没出现时运行 /reload-skills"
	codexHint  = "新技能会自动识别，没出现时重启 Codex；在请求里写上 frpdeck，或输入 $frpdeck 调用"
)

// agents is ordered the way a guide lists them.
var agents = []Agent{
	{Key: "claude", Name: "Claude Code", Dir: "~/.claude/skills", AltDir: "$CLAUDE_CONFIG_DIR/skills", AltEnv: "CLAUDE_CONFIG_DIR",
		ProjectDir: ".claude/skills", Markers: []string{".claude"}, MarkerEnv: "CLAUDE_CONFIG_DIR", Hint: claudeHint},
	{Key: "codex", Name: "Codex", Dir: "~/.agents/skills", ProjectDir: ".agents/skills",
		Markers: []string{".codex"}, MarkerEnv: "CODEX_HOME", Hint: codexHint},
	{Key: "gemini", Name: "Gemini CLI", Dir: "~/.gemini/skills", ProjectDir: ".agents/skills", Markers: []string{".gemini"}, Hint: hotReload},
	{Key: "cursor", Name: "Cursor", Dir: "~/.cursor/skills", ProjectDir: ".agents/skills", Markers: []string{".cursor"}, Hint: hotReload},
	{Key: "copilot", Name: "GitHub Copilot", Dir: "~/.copilot/skills", ProjectDir: ".agents/skills", Markers: []string{".copilot"}, Hint: hotReload},
	{Key: "opencode", Name: "OpenCode", Dir: "~/.config/opencode/skills", AltDir: "$XDG_CONFIG_HOME/opencode/skills", AltEnv: "XDG_CONFIG_HOME",
		ProjectDir: ".agents/skills", Markers: []string{".config/opencode"}, Hint: hotReload},
	{Key: "goose", Name: "Goose", Dir: "~/.config/goose/skills", AltDir: "$XDG_CONFIG_HOME/goose/skills", AltEnv: "XDG_CONFIG_HOME",
		ProjectDir: ".agents/skills", Markers: []string{".config/goose"}, Hint: hotReload},
	{Key: "amp", Name: "Amp", Dir: "~/.config/agents/skills", AltDir: "$XDG_CONFIG_HOME/agents/skills", AltEnv: "XDG_CONFIG_HOME",
		ProjectDir: ".agents/skills", Markers: []string{".config/amp"}, Hint: hotReload},
	{Key: "crush", Name: "Crush", Dir: "~/.config/crush/skills", ProjectDir: ".crush/skills", Markers: []string{".config/crush"}, Hint: hotReload},
	{Key: "windsurf", Name: "Windsurf", Dir: "~/.codeium/windsurf/skills", ProjectDir: ".windsurf/skills", Markers: []string{".codeium/windsurf"}, Hint: hotReload},
	{Key: "kiro", Name: "Kiro", Dir: "~/.kiro/skills", ProjectDir: ".kiro/skills", Markers: []string{".kiro"}, Hint: hotReload},
	{Key: "qoder", Name: "Qoder", Dir: "~/.qoder/skills", ProjectDir: ".qoder/skills", Markers: []string{".qoder"}, Hint: hotReload},
	{Key: "trae", Name: "Trae", Dir: "~/.trae/skills", ProjectDir: ".trae/skills", Markers: []string{".trae"}, Hint: hotReload},
	{Key: "qwen", Name: "Qwen Code", Dir: "~/.qwen/skills", ProjectDir: ".qwen/skills", Markers: []string{".qwen"}, Hint: hotReload},
	{Key: "droid", Name: "Factory Droid", Dir: "~/.factory/skills", ProjectDir: ".agents/skills", Markers: []string{".factory"}, Hint: hotReload},
	{Key: "cline", Name: "Cline", Dir: "~/.agents/skills", ProjectDir: ".agents/skills", Markers: []string{".cline"}, Hint: hotReload},
	{Key: "kimi", Name: "Kimi Code", Dir: "~/.agents/skills", ProjectDir: ".agents/skills", Markers: []string{".kimi-code", ".kimi"}, Hint: hotReload},
}

// Agents lists the agents the skill can be installed for.
func Agents() []Agent { return append([]Agent(nil), agents...) }

// Installed says whether the agent is on the machine of e.
func (a Agent) Installed(e Env) bool {
	if a.MarkerEnv != "" && e.Getenv(a.MarkerEnv) != "" {
		return true
	}
	for _, m := range a.Markers {
		if st, err := os.Stat(filepath.Join(e.Home, m)); err == nil && st.IsDir() {
			return true
		}
	}
	return false
}

// skillsDir is where the agent loads personal skills from, on the machine of e.
func (a Agent) skillsDir(e Env) (string, error) {
	pattern := a.Dir
	if a.AltEnv != "" && e.Getenv(a.AltEnv) != "" {
		pattern = a.AltDir
	}
	return expand(pattern, e)
}

// expand resolves a directory written with "~" or "$VARIABLE" to a path.
func expand(pattern string, e Env) (string, error) {
	if rest, ok := strings.CutPrefix(pattern, "~/"); ok {
		if e.Home == "" || !filepath.IsAbs(e.Home) {
			return "", errors.New("找不到用户主目录（$HOME 不是绝对路径），无法确定技能目录；请用 --dir 指定")
		}
		return filepath.Join(e.Home, rest), nil
	}
	if name, ok := strings.CutPrefix(pattern, "$"); ok {
		variable, tail, _ := strings.Cut(name, "/")
		value := e.Getenv(variable)
		if value == "" || !filepath.IsAbs(value) {
			return "", fmt.Errorf("$%s 不是绝对路径，无法确定技能目录 %s；请用 --dir 指定", variable, pattern)
		}
		return filepath.Join(value, tail), nil
	}
	return "", fmt.Errorf("无法确定技能目录 %s；请用 --dir 指定", pattern)
}

type skillFile struct {
	rel  string
	data []byte
}

// skillFiles lists the skill by reading the embedded directory once:
// SKILL.md first, then the other files by path.
var skillFiles = sync.OnceValues(func() ([]skillFile, error) {
	var out []skillFile
	err := fs.WalkDir(FS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := FS.ReadFile(path)
		if err != nil {
			return err
		}
		out = append(out, skillFile{rel: path, data: data})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].rel == "SKILL.md") != (out[j].rel == "SKILL.md") {
			return out[i].rel == "SKILL.md"
		}
		return out[i].rel < out[j].rel
	})
	return out, nil
})

// Files lists the skill's files by their path relative to the skill directory.
func Files() []string {
	files, _ := skillFiles()
	names := make([]string, len(files))
	for i, f := range files {
		names[i] = f.rel
	}
	return names
}

// Read returns a file of the skill: "" or "SKILL.md" for the skill itself,
// else one of Files().
func Read(path string) ([]byte, error) {
	if path == "" || path == "SKILL.md" {
		return FS.ReadFile("SKILL.md")
	}
	files, err := skillFiles()
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if f.rel == path {
			return f.data, nil
		}
	}
	return nil, fmt.Errorf("技能里没有文件 %q（可用: %s）", path, strings.Join(Files(), ", "))
}

// Description is the description in the skill's frontmatter: what the skill
// is for and when an agent should reach for it.
func Description() string {
	src, _ := Read("SKILL.md")
	for _, line := range strings.Split(string(src), "\n")[1:] { // after the opening ---
		if line == "---" {
			break
		}
		if v, ok := strings.CutPrefix(line, "description:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Info describes the skill for an agent that has not installed it: what it
// holds, how to install and read it, and which agent loads skills from where.
// Version is the version of the frpdeck the skill is embedded in.
func Info(e Env, version string) map[string]any {
	list := make([]map[string]any, 0, len(agents))
	for _, a := range agents {
		shown := a.Dir
		if a.AltEnv != "" && e.Getenv(a.AltEnv) != "" {
			shown = a.AltDir
		}
		list = append(list, map[string]any{
			"key": a.Key, "name": a.Name, "dir": shown, "projectDir": a.ProjectDir, "installed": a.Installed(e),
		})
	}
	return map[string]any{
		"name":        Name,
		"version":     version,
		"description": Description(),
		"files":       Files(),
		"guide":       "frpdeck skill",
		"install":     "frpdeck skill install [--agent <key>] [--dir <skills-dir>] [--force]",
		"read":        "frpdeck skill show [file]",
		"agents":      list,
	}
}

// Target is a skills directory to install the skill into: an agent's, or one
// chosen by hand (Agent is zero then).
type Target struct {
	Agent Agent
	Dir   string
}

// Targets says where `frpdeck skill install` writes: the directory of the
// agent named by its key, a directory given as it is, or, with neither, the
// directories of every agent that is on the machine (one that two agents
// share is listed once).
func Targets(e Env, agentKey, dir string) ([]Target, error) {
	switch {
	case agentKey != "" && dir != "":
		return nil, errors.New("--agent 与 --dir 只能给一个")
	case dir != "":
		if rest, ok := strings.CutPrefix(dir, "~/"); ok {
			dir = filepath.Join(e.Home, rest)
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			return nil, err
		}
		return []Target{{Dir: abs}}, nil
	case agentKey != "":
		for _, a := range agents {
			if a.Key == agentKey {
				d, err := a.skillsDir(e)
				if err != nil {
					return nil, err
				}
				return []Target{{Agent: a, Dir: d}}, nil
			}
		}
		return nil, fmt.Errorf("不支持的 Agent %q（可用: %s）", agentKey, keys())
	}

	var targets []Target
	seen := map[string]bool{}
	for _, a := range agents {
		if !a.Installed(e) {
			continue
		}
		d, err := a.skillsDir(e)
		if err != nil {
			return nil, err
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		targets = append(targets, Target{Agent: a, Dir: d})
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("本机没有识别到 AI Agent，请用 --agent 指定（%s），或用 --dir 指定技能目录", keys())
	}
	return targets, nil
}

func keys() string {
	out := make([]string, len(agents))
	for i, a := range agents {
		out[i] = a.Key
	}
	return strings.Join(out, ", ")
}

// DifferentError says that files of the skill are already in a directory,
// with other content than the ones embedded here.
type DifferentError struct {
	Dir   string   // the skills directory
	Files []string // the files that differ, by path relative to the skill
}

func (e *DifferentError) Error() string {
	return fmt.Sprintf("%s 下已有内容不同的 frpdeck 技能文件（%s）；确认覆盖请加 --force", e.Dir, strings.Join(e.Files, ", "))
}

// Result is what an install did.
type Result struct {
	Agent     string   `json:"agent,omitempty"` // the agent's key; none for a directory chosen by hand
	AgentName string   `json:"agentName,omitempty"`
	Dir       string   `json:"dir"`       // the skills directory
	SkillDir  string   `json:"skillDir"`  // the skill inside it
	SkillFile string   `json:"skillFile"` // its SKILL.md
	Status    string   `json:"status"`    // installed, unchanged or updated
	Changed   []string `json:"changed"`   // the files written, by path relative to the skill
	Files     []string `json:"files"`     // every file of the skill
	Hint      string   `json:"hint,omitempty"`
}

// diff lists the files of the skill that an install would write into the
// directory (missing there, or there with other content), and among them the
// ones that differ from what is embedded here.
func diff(target Target) (write []skillFile, different []string, err error) {
	files, err := skillFiles()
	if err != nil {
		return nil, nil, err
	}
	root := filepath.Join(target.Dir, Name)
	for _, f := range files {
		path := filepath.Join(root, f.rel)
		existing, readErr := os.ReadFile(path)
		switch {
		case errors.Is(readErr, fs.ErrNotExist):
			write = append(write, f)
		case readErr != nil:
			return nil, nil, readErr
		case string(existing) == string(f.data):
			// the same file: nothing to do
		default:
			write = append(write, f)
			different = append(different, f.rel)
		}
	}
	return write, different, nil
}

// Check is what stops Install short of writing: a file of the skill is in the
// directory with other content (a DifferentError), or the directory cannot be
// read. It writes nothing.
func Check(target Target) error {
	_, different, err := diff(target)
	if err != nil {
		return err
	}
	if len(different) > 0 {
		return &DifferentError{Dir: target.Dir, Files: different}
	}
	return nil
}

// Install writes the skill into a skills directory. A file that is already
// there with other content is replaced only with force, and then only after
// every differing file is known, so a refused install has written nothing.
// Files that are not the skill's are left alone.
func Install(target Target, force bool) (*Result, error) {
	write, different, err := diff(target)
	if err != nil {
		return nil, err
	}
	if len(different) > 0 && !force {
		return nil, &DifferentError{Dir: target.Dir, Files: different}
	}
	root := filepath.Join(target.Dir, Name)
	for _, f := range write {
		path := filepath.Join(root, f.rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, err
		}
		if err := replaceFile(path, f.data); err != nil {
			return nil, err
		}
	}

	r := &Result{
		Agent: target.Agent.Key, AgentName: target.Agent.Name, Hint: target.Agent.Hint,
		Dir: target.Dir, SkillDir: root, SkillFile: filepath.Join(root, "SKILL.md"),
		Status: "unchanged", Changed: []string{}, Files: Files(),
	}
	if len(write) > 0 {
		r.Status = "installed"
		if len(different) > 0 {
			r.Status = "updated"
		}
		for _, f := range write {
			r.Changed = append(r.Changed, f.rel)
		}
	}
	return r, nil
}

// replaceFile writes a file whole: into a temporary file next to it, which
// then takes the file's place.
func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
