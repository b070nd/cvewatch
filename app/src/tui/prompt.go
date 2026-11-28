package tui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/b070nd/cvewatch/app/src/confdoc"
	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/ops"
	"github.com/b070nd/cvewatch/app/src/projectfile"
	"github.com/b070nd/cvewatch/app/src/query"
)

type promptKind int

const (
	pkStatus     promptKind = iota // a note for a status change
	pkAssign                       // owner, due date, ticket
	pkPath                         // a folder to scan
	pkMerge                        // a folder or file whose stack is merged into one project
	pkBulk                         // a note for a status change of the selected issues
	pkBulkAssign                   // owner, due date and ticket for the selected issues
	pkEvidence                     // a note and a link attached to an environment
	pkEdit                         // the value of one field of a project file
	pkNew                          // a project made from a name, without scanning a folder
	pkTemplate                     // a project made from a template; project holds the template's name
	pkRename                       // the new name of a project
	pkDuplicate                    // the name of the copy of a project
	pkDelete                       // the name of the project to delete, typed to confirm
	pkSetting                      // the value of a setting, or what a new item of a list needs
	pkLock                         // the file of a lockfile to add to a project, or to the project being set up
	pkTech                         // a technology of the person's own: name, keywords, category, CPE
)

type field struct {
	label  string
	in     input
	secret bool   // what is typed is hidden
	hint   string // what this field wants, shown instead of the prompt's hint while it has the focus
}

// prompt is a small inline form shown at the bottom of the screen: one or a
// few single-line fields. Whatever is typed goes to ops unchecked; ops
// decides what is valid. The prompt stays open while the write runs, and
// comes back with its values and the reason when ops refuses.
type prompt struct {
	kind   promptKind
	title  string
	hint   string
	fields []field
	idx    int
	box    *folderBox // pkPath, pkLock

	bound bool   // about a finding of the context it was opened in; a change of the context cancels it
	ctx   tenant // that context

	submitting bool   // the write is in flight; the prompt stays open until it ends
	problem    string // why the last submit was refused

	change  ops.Change     // pkStatus
	assign  ops.Assignment // pkAssign
	selEnv  model.Env      // pkStatus, pkAssign: the environment that was selected; whole makes the change cover them all
	whole   bool
	retitle func(env model.Env) string
	bulk    model.Status   // pkBulk
	attach  ops.Attachment // pkEvidence

	project string                                                                // pkEdit, pkRename, pkDuplicate, pkDelete: the project
	known   []projectfile.Issue                                                   // pkEdit: the problems the file had before
	build   func(vals []string) (label string, edits []projectfile.Op, err error) // pkEdit

	act func(m *app, vals []string) (tea.Cmd, error) // pkTech: what the answers start, or why they are refused

	crumb  string                                                              // pkSetting: the setting, for the breadcrumb
	sbuild func(vals []string) (label string, edits []confdoc.Edit, err error) // pkSetting
}

func (p *prompt) view(w, h int) []string {
	lines := []string{stBold.Render(trunc(p.title, w))}
	if p.box != nil {
		bl := p.box.view(w, h)
		lines = append(lines, bl[:2]...)
		if h >= 10 { // a short terminal keeps the room for the page above
			lines = append(lines, stMuted.Render(trunc("  "+p.hint, w)))
		}
		lines = append(lines, p.status(w)...)
		return append(lines, bl[2:]...)
	}
	lw := 0
	for _, f := range p.fields {
		lw = max(lw, width(f.label))
	}
	var rows []string
	for i, f := range p.fields {
		mark := "  "
		if i == p.idx {
			mark = "> "
		}
		show := p.fields[i].in.view
		if f.secret {
			show = p.fields[i].in.viewHidden
		}
		rows = append(rows, mark+pad(f.label, lw)+": "+show(w-lw-6, i == p.idx))
	}
	hint := p.hint
	if h := p.fields[p.idx].hint; h != "" {
		hint = h
	}
	var tail []string
	if hint != "" {
		tail = append(tail, stMuted.Render(trunc("  "+hint, w)))
	}
	tail = append(tail, p.status(w)...)
	// a short terminal shows the fields around the focused one, and the last of
	// the lines under them: the problem when there is one
	if room := max(h-5, 2) - 1; len(rows)+len(tail) > room {
		if room-len(tail) < 1 {
			tail = tail[max(len(tail)-1, 0):]
		}
		n := max(room-len(tail), 1)
		start := min(max(p.idx-n/2, 0), max(len(rows)-n, 0))
		rows = rows[start:min(start+n, len(rows))]
	}
	lines = append(lines, rows...)
	lines = append(lines, tail...)
	return lines
}

// status is the line about the last submit: still running, or refused.
func (p *prompt) status(w int) []string {
	switch {
	case p.submitting:
		return []string{stMuted.Render("  working...")}
	case p.problem != "":
		return []string{stErr.Render("  problem: ") + trunc(p.problem, w-12)}
	}
	return nil
}

// startStatus asks for a note, then changes the status of the selected
// environment of the open issue; ctrl+p in the prompt makes it the whole
// project. not-affected is a human assertion, so its label says a reason is
// required; ops enforces it.
func (m *app) startStatus(st model.Status) {
	d := m.fnd.det
	if d == nil || d.loading || d.err != nil || len(d.is.Targets) == 0 {
		m.fail("nothing selected: open an issue with an environment first")
		return
	}
	t := d.is.Targets[d.sel.at()]
	if m.foreign(t.Project) {
		return
	}
	c := ops.Change{ID: d.is.ID, Project: t.Project, Env: t.Env, Status: st}
	label := "Note (optional)"
	if st.NeedsReason() {
		label = "Reason (required)"
	}
	retitle := func(env model.Env) string {
		return oneLine(c.ID + " " + changeWords[st] + ": " + where(c.Project, env))
	}
	m.openBound(&prompt{kind: pkStatus, title: retitle(c.Env), change: c, selEnv: t.Env, retitle: retitle, fields: []field{{label: label}}, hint: noteHint(st) + wholeHint})
}

// openBound shows a prompt about a finding; it belongs to the context it is opened in.
func (m *app) openBound(p *prompt) {
	p.bound, p.ctx = true, m.tenant
	m.prm = p
}

// wholeHint is what a prompt that can cover every environment says about it.
const wholeHint = "; ctrl+p switches between this environment and all of the project"

// toggleWhole switches a status or assign prompt between the selected
// environment and every environment of the project.
func (p *prompt) toggleWhole() {
	p.whole = !p.whole
	env := p.selEnv
	if p.whole {
		env = ""
	}
	switch p.kind {
	case pkStatus:
		p.change.Env = env
	case pkAssign:
		p.assign.Env = env
	}
	p.title = p.retitle(env)
}

func canWhole(m *app) bool { return m.prm != nil && m.prm.retitle != nil }

// noteHint is what the prompt says about the note: enter saves at once unless
// the status is a human assertion that needs its reason.
func noteHint(st model.Status) string {
	if st.NeedsReason() {
		return "say why it does not apply here; enter saves, an empty reason is refused"
	}
	return "enter saves now; the note is optional (a merge request or ticket link is a good one)"
}

// bulkChanges are the changes that give every selected issue of the context
// the status st; ops decides which environments that touches.
func (m *app) bulkChanges(st model.Status, note string) []ops.Change {
	return ops.StatusChanges(m.picked(), st, note)
}

// picked are the selected issues of the context.
func (m *app) picked() []query.Issue {
	var out []query.Issue
	for _, is := range m.dataIssues() {
		if m.fnd.sel[issueKey(is)] && m.inContext(rowProject(is)) {
			out = append(out, is)
		}
	}
	return out
}

// startBulkAssign asks once for the owner, due date and ticket of every open
// environment of the selected issues.
func (m *app) startBulkAssign() {
	as := ops.Assignments(m.picked(), ops.Assignment{Owner: ops.Set("x")})
	if len(as) == 0 {
		m.fail("nothing to assign in the selected issues")
		return
	}
	title := fmt.Sprintf("Assign %s, %s", plural(len(m.fnd.sel), "issue", "issues"), plural(len(as), "open finding", "open findings"))
	m.openBound(&prompt{kind: pkBulkAssign, title: title, hint: ops.AssignHint + "; a person's owner replaces the project's default",
		fields: []field{{label: "Owner"}, {label: "Due"}, {label: "Ticket"}}})
}

// startBulk asks for one note for the status change of every selected issue.
func (m *app) startBulk(st model.Status) {
	n := len(m.fnd.sel)
	cs := m.bulkChanges(st, "")
	if n == 0 || len(cs) == 0 {
		m.fail("nothing to change in the selected issues")
		return
	}
	label := "Note (optional)"
	if st.NeedsReason() {
		label = "Reason (required)"
	}
	title := fmt.Sprintf("%s, %s: %s", plural(n, "issue", "issues"), plural(len(cs), "finding", "findings"), changeWords[st])
	m.openBound(&prompt{kind: pkBulk, bulk: st, title: title, fields: []field{{label: label}}, hint: noteHint(st)})
}

// startEvidence asks for a note and a link to attach to the selected
// environment. ops decides whether they are acceptable.
func (m *app) startEvidence() {
	d := m.fnd.det
	if d == nil || d.loading || d.err != nil || len(d.is.Targets) == 0 {
		m.fail("nothing selected: open an issue with an environment first")
		return
	}
	t := d.is.Targets[d.sel.at()]
	if m.foreign(t.Project) {
		return
	}
	a := ops.Attachment{ID: d.is.ID, Project: t.Project, Env: t.Env}
	m.openBound(&prompt{kind: pkEvidence, attach: a, title: oneLine("Add evidence to " + a.ID + " in " + where(a.Project, a.Env)),
		hint:   "a note, a link or both; the link must be a plain http(s) address",
		fields: []field{{label: "Note"}, {label: "Link"}}})
}

func (m *app) startAssign(whole bool) {
	d := m.fnd.det
	if d == nil || d.loading || d.err != nil || len(d.is.Targets) == 0 {
		m.fail("nothing selected: open an issue with an environment first")
		return
	}
	t := d.is.Targets[d.sel.at()]
	if m.foreign(t.Project) {
		return
	}
	a := ops.Assignment{ID: d.is.ID, Project: t.Project, Env: t.Env}
	retitle := func(env model.Env) string {
		return oneLine("Assign " + a.ID + " in " + where(a.Project, env))
	}
	p := &prompt{kind: pkAssign, assign: a, selEnv: t.Env, retitle: retitle,
		hint:   ops.AssignHint + wholeHint,
		fields: []field{{label: "Owner"}, {label: "Due"}, {label: "Ticket"}}}
	p.fields[0].in.set(t.Owner)
	if !t.Due.IsZero() {
		p.fields[1].in.set(day(t.Due))
	}
	p.fields[2].in.set(t.Ticket)
	p.title = retitle(a.Env)
	if whole {
		p.toggleWhole()
	}
	m.openBound(p)
}

func (m *app) startPath() {
	what := "Scan a folder for a new project"
	if m.frm != nil {
		what = "Scan a folder and merge what it finds into this project"
	}
	m.prm = &prompt{kind: pkPath, title: what, hint: "a repository or monorepo folder, or a Dockerfile, compose file or manifest; nothing in it is executed",
		box: newFolderBox()}
}

// startFilePath asks for the one file a project is proposed from.
func (m *app) startFilePath() {
	m.prm = &prompt{kind: pkPath, title: "Add a project from a Dockerfile, compose file or manifest",
		hint: "a Dockerfile, compose file, Kubernetes manifest or Terraform file; a folder opens with tab; nothing in it is executed",
		box:  newBox(boxSource, "File")}
}

// promptEnter moves to the next field, or submits from the last one.
func (m *app) promptEnter() tea.Cmd {
	p := m.prm
	if p.box == nil && p.idx < len(p.fields)-1 {
		p.idx++
		return nil
	}
	return m.promptSubmit()
}

func (m *app) promptSubmit() tea.Cmd {
	p := m.prm
	if p.submitting {
		return nil
	}
	val := func(i int) string { return strings.TrimSpace(p.fields[i].in.String()) }
	switch p.kind {
	case pkStatus:
		c := p.change
		if m.foreign(c.Project) {
			m.prm = nil
			return nil
		}
		c.Note = val(0)
		return m.start("saving...", "status "+c.ID+" "+where(c.Project, c.Env), reList|reDetail, p, resolveCmd(m.b, c))
	case pkBulk:
		cs := m.bulkChanges(p.bulk, val(0))
		if len(cs) == 0 {
			p.problem = "nothing left to change in the selected issues"
			return nil
		}
		return m.start("saving...", "bulk", reList|reDetail, p, bulkCmd(m.b, cs))
	case pkBulkAssign:
		if val(0) == "" && val(1) == "" && val(2) == "" {
			p.problem = "give an owner, a due date or a ticket"
			return nil
		}
		tmpl, err := ops.ParseAssignment(val(0), val(1), val(2))
		if err != nil {
			p.problem = err.Error()
			m.fail(err.Error())
			return nil
		}
		as := ops.Assignments(m.picked(), tmpl)
		if len(as) == 0 {
			p.problem = "nothing left to assign in the selected issues"
			return nil
		}
		return m.start("saving...", "bulk", reList|reDetail, p, bulkAssignCmd(m.b, as))
	case pkEvidence:
		a := p.attach
		if m.foreign(a.Project) {
			m.prm = nil
			return nil
		}
		a.Note, a.URL = val(0), val(1)
		return m.start("saving...", "evidence "+a.ID+" "+where(a.Project, a.Env), reDetail, p, attachCmd(m.b, a))
	case pkAssign:
		a := p.assign
		if m.foreign(a.Project) {
			m.prm = nil
			return nil
		}
		parsed, err := ops.ParseAssignment(val(0), val(1), val(2))
		if err != nil {
			p.problem = err.Error()
			m.fail(err.Error())
			return nil
		}
		a.Owner, a.Due, a.Ticket = parsed.Owner, parsed.Due, parsed.Ticket
		return m.start("saving...", "assign "+a.ID+" "+where(a.Project, a.Env), reList|reDetail, p, assignCmd(m.b, a))
	case pkEdit:
		vals := make([]string, len(p.fields))
		for i := range vals {
			vals[i] = val(i)
		}
		label, edits, err := p.build(vals)
		if err != nil {
			p.problem = err.Error()
			return nil
		}
		return m.previewEdit(p.project, p.known, label, edits, "", p)
	case pkSetting:
		vals := make([]string, len(p.fields))
		for i := range vals {
			vals[i] = val(i)
		}
		label, edits, err := p.sbuild(vals)
		if err != nil {
			p.problem = err.Error()
			return nil
		}
		return m.previewSettings(label, p.crumb, edits, p)
	case pkNew:
		return m.submitNew(p, val(0), val(1))
	case pkTemplate:
		return m.submitTemplate(p, val(0))
	case pkRename, pkDuplicate:
		verb := ops.VerbRename
		if p.kind == pkDuplicate {
			verb = ops.VerbDuplicate
		}
		if val(0) == "" {
			p.problem = "give the new name"
			return nil
		}
		return m.previewLife(ops.LifecycleRequest{Verb: verb, Project: p.project, NewName: val(0)}, p)
	case pkLock:
		return m.lockPicked(p)
	case pkMerge:
		path := p.box.chosen()
		if path == "" {
			p.problem = "no folder or file given"
			return nil
		}
		return m.previewMerge(p, path)
	case pkTech:
		vals := make([]string, len(p.fields))
		for i := range vals {
			vals[i] = val(i)
		}
		cmd, err := p.act(m, vals)
		if err != nil {
			p.problem = oneLine(err.Error())
		}
		return cmd
	case pkDelete:
		if val(0) != p.project || m.prj.life == nil {
			p.problem = "type the name of the project exactly, " + p.project + ", to delete it"
			return nil
		}
		return m.applyLife(p)
	}
	path := p.box.chosen()
	if path == "" {
		p.problem = "no folder given: type a folder, or a Dockerfile, compose file or manifest"
		m.fail(p.problem)
		return nil
	}
	if m.frm != nil {
		return m.start("scanning...", "scan", 0, p, scanCmd(m.b, path))
	}
	return m.start("scanning...", "flow", 0, p, startFlowCmd(m.b, "", path))
}

// startLockPath asks for the file of a lockfile to add to a project, or to the
// project being set up when project is empty.
func (m *app) startLockPath(project string) {
	title := "Add a lockfile to the project being set up"
	if project != "" {
		title = "Add a lockfile to " + project
	}
	m.prm = &prompt{kind: pkLock, title: oneLine(title), project: project,
		hint: "a package-lock.json, composer.lock, go.sum or another lockfile, the type is taken from its name; a Dockerfile or compose file is merged like a scan",
		box:  newBox(boxLockfile, "Lockfile")}
}
