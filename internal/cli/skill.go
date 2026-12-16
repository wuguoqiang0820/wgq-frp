package cli

import (
	"errors"
	"fmt"
	"strings"

	"frpdeck/internal/skill"
)

// ---------- skill ----------

// cmdSkill is frpdeck's Agent Skill. Without a subcommand it says how to give
// the skill to an agent, `install` writes it where an agent loads its skills
// from, and `show` prints it to be read at once.
func cmdSkill(e skill.Env, opts GlobalOpts, args []string) int {
	if len(args) == 0 {
		return skillGuide(e, opts)
	}
	switch args[0] {
	case "install":
		return cmdSkillInstall(e, opts, args[1:])
	case "show":
		return cmdSkillShow(opts, args[1:])
	default:
		return emitErr(opts, ExitUsage, "用法: frpdeck skill <install|show>；不带子命令查看安装指引")
	}
}

// cmdSchema prints the command schema, or with words after it only the
// commands they begin: `frpdeck schema server deploy`.
func cmdSchema(opts GlobalOpts, words []string) int {
	if len(words) == 0 {
		return emitOK(opts, commandSchema(), "")
	}
	prefix := strings.Join(words, " ")
	var found []map[string]any
	for _, c := range commandSchema()["commands"].([]map[string]any) {
		if cmd, _ := c["command"].(string); cmd == prefix || strings.HasPrefix(cmd, prefix+" ") {
			found = append(found, c)
		}
	}
	if len(found) == 0 {
		return emitErr(opts, ExitNotFound, fmt.Sprintf("没有以 %q 开头的命令；运行 `frpdeck schema --json` 列出全部命令", prefix))
	}
	return emitOK(opts, map[string]any{"commands": found}, "")
}

var skillStatusWord = map[string]string{
	"installed": "新建",
	"unchanged": "已是最新",
	"updated":   "已更新",
}

// cmdSkillInstall writes the skill into the directories of skill.Targets.
// Every directory is checked before any is written, so one that would be
// refused leaves the others as they were.
func cmdSkillInstall(e skill.Env, opts GlobalOpts, args []string) int {
	fs := newFlagSet("skill install")
	agentKey := fs.String("agent", "", "Install for this agent only (a key of skill.agents)")
	dir := fs.String("dir", "", "A skills directory; the skill goes into its frpdeck/ subdirectory")
	force := fs.Bool("force", false, "Replace files of the skill that have other content")
	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if fs.NArg() > 0 {
		return emitErr(opts, ExitUsage, "多余的位置参数: "+strings.Join(fs.Args(), " "))
	}
	targets, err := skill.Targets(e, *agentKey, *dir)
	if err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if !*force {
		for _, target := range targets {
			if err := skill.Check(target); err != nil {
				return skillFailure(opts, err)
			}
		}
	}
	results := make([]*skill.Result, 0, len(targets))
	for _, target := range targets {
		r, err := skill.Install(target, *force)
		if err != nil {
			return skillFailure(opts, err)
		}
		results = append(results, r)
	}
	return emitOK(opts, map[string]any{"version": Version, "installs": results}, skillReport(results))
}

// skillFailure prints what stopped an install: files that differ exit 6, with
// the files named in details.
func skillFailure(opts GlobalOpts, err error) int {
	var different *skill.DifferentError
	if errors.As(err, &different) {
		return emitErrWith(opts, ExitConflict, err, map[string]any{"dir": different.Dir, "differing": different.Files})
	}
	return emitErr(opts, ExitGeneral, err.Error())
}

func skillReport(results []*skill.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "frpdeck Agent Skill 已就位（%d 个文件，随 frpdeck %s 发布）\n", len(skill.Files()), Version)
	for _, r := range results {
		who := r.AgentName
		if who == "" {
			who = "指定目录"
		}
		fmt.Fprintf(&b, "  %-16s %-8s %s\n", who, skillStatusWord[r.Status], r.SkillFile)
		if r.Hint != "" {
			fmt.Fprintf(&b, "  %-16s %s\n", "", r.Hint)
		}
	}
	b.WriteString("\n不安装也能用: frpdeck skill show 直接输出 SKILL.md，让 Agent 读完照做\n")
	return b.String()
}

// skillGuide says how to give the skill to an agent: the commands, and where
// each agent loads its skills from.
func skillGuide(e skill.Env, opts GlobalOpts) int {
	info := skill.Info(e, Version)
	if opts.JSON {
		return emitOK(opts, info, "")
	}
	var b strings.Builder
	b.WriteString(`frpdeck skill - Agent Skill：让 AI Agent 照着手册操作 frpdeck

Skill（SKILL.md 与 references/ 下的参考文件）随二进制一起发布，讲的就是这个版本的 CLI。

安装:
  frpdeck skill install                    装进本机已安装的全部 Agent（自动识别）
  frpdeck skill install --agent <key>      只装进一个 Agent
  frpdeck skill install --dir <技能目录>    装进指定目录，例如项目级的 <repo>/.claude/skills
  frpdeck skill install --force            已有内容不同的文件时覆盖（升级 frpdeck 后重新安装）

不安装也能用:
  frpdeck skill show                       输出 SKILL.md
  frpdeck skill show references/tunnels.md 输出一份参考文件

--agent 可选值（个人技能目录；括号内是项目级目录，相对仓库根目录）:
`)
	for _, a := range info["agents"].([]map[string]any) {
		fmt.Fprintf(&b, "  %-9s %-16s %-28s (%s)", a["key"], a["name"], a["dir"], a["projectDir"])
		if a["installed"] == true { // what `frpdeck skill install` finds without --agent
			b.WriteString("  ← 本机已安装")
		}
		b.WriteString("\n")
	}
	// What an agent needs to pick the skill up, once per distinct advice.
	var order []string
	byHint := map[string][]string{}
	for _, a := range skill.Agents() {
		if _, seen := byHint[a.Hint]; !seen {
			order = append(order, a.Hint)
		}
		byHint[a.Hint] = append(byHint[a.Hint], a.Name)
	}
	b.WriteString("\n装好后:\n")
	for _, hint := range order {
		names := byHint[hint]
		if len(names) > 3 {
			names = []string{"其他 Agent"}
		}
		fmt.Fprintf(&b, "  %s: %s\n", strings.Join(names, " / "), hint)
	}
	b.WriteString("\n卸载: 删除对应的技能目录，例如 ~/.claude/skills/frpdeck\n")
	fmt.Fprint(stdout, b.String())
	return ExitOK
}

// cmdSkillShow prints a file of the skill: SKILL.md, or one named by its path
// relative to the skill directory.
func cmdSkillShow(opts GlobalOpts, args []string) int {
	fs := newFlagSet("skill show")
	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if fs.NArg() > 1 {
		return emitErr(opts, ExitUsage, "用法: frpdeck skill show [file]；不带参数输出 SKILL.md")
	}
	name := "SKILL.md"
	if fs.NArg() == 1 {
		name = fs.Args()[0]
	}
	data, err := skill.Read(name)
	if err != nil {
		return emitErr(opts, ExitNotFound, err.Error())
	}
	if opts.JSON {
		return emitOK(opts, map[string]any{"name": skill.Name, "version": Version, "file": name, "files": skill.Files(), "content": string(data)}, "")
	}
	_, _ = stdout.Write(data)
	return ExitOK
}
