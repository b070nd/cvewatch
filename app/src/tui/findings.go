package tui

import (
	"fmt"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/b070nd/cvewatch/app/src/model"
	"github.com/b070nd/cvewatch/app/src/ops"
	"github.com/b070nd/cvewatch/app/src/priority"
	"github.com/b070nd/cvewatch/app/src/query"
	"github.com/b070nd/cvewatch/app/src/status"
)

// issueList is the searchable, selectable list of issues that the Findings and
// the Overview screen both show: the rows, the cursor, the severity floor and
// the search text. Each screen has its own, so one search does not narrow the other.
type issueList struct {
	vp        viewport // over the lead rows and then vis; follows its row by key
	vis       []query.Issue
	min       model.Severity
	text      string
	filtering bool
	in        input
	hist      []string // the filters kept with enter, latest last
	back      int      // while typing: how far up/down went into hist; 0 is the text being typed
	typed     string   // what was typed before going up into hist
	sortBy    int      // index in sortCols; 0 is the priority order
	desc      bool
	sel       map[string]bool // issues marked for a change of many, by issueKey; always among vis

	lead    []status.Problem        // rows before the issues: the problems that wait for a person (Overview)
	grouped bool                    // the rows are of several projects and are listed in a section each
	per     int                     // at most this many rows of each project; 0 for all
	secs    map[string]query.Counts // by project: all its rows that passed the filter, also those the top left out
	room    int                     // the lines the list was last given, for a click
}

type findingsState struct {
	issueList
	det *detail
}

// minCycle is the order `s` steps through; unknown means no minimum.
var minCycle = []model.Severity{model.SevUnknown, model.SevLow, model.SevMedium, model.SevHigh, model.SevCritical}

func minLabel(s model.Severity) string {
	if s.Rank() == 0 {
		return "all"
	}
	return string(s) + "+"
}

// refit filters the issues again after they or the filter changed and puts
// the cursor back on its issue.
func (l *issueList) refit(all, wide []query.Issue) {
	l.vis = query.NarrowFrom(all, wide, l.min, l.text)
	sortIssues(l.vis, l.sortBy, l.desc, l.grouped)
	l.secs = nil
	if l.grouped {
		l.secs = map[string]query.Counts{}
		by := map[string][]query.Issue{}
		for _, is := range l.vis {
			by[rowProject(is)] = append(by[rowProject(is)], is)
		}
		for p, rows := range by {
			l.secs[p] = query.Count(rows)
		}
	}
	if l.per > 0 {
		shown := map[string]int{}
		l.vis = slices.DeleteFunc(l.vis, func(is query.Issue) bool {
			shown[rowProject(is)]++
			return shown[rowProject(is)] > l.per
		})
	}
	l.vp.refit(len(l.lead)+len(l.vis), l.rowKey)
	for key := range l.sel {
		if !slices.ContainsFunc(l.vis, func(is query.Issue) bool { return issueKey(is) == key }) {
			delete(l.sel, key)
		}
	}
}

// rowKey is the identity of row i of the list, so that the cursor follows its row.
func (l *issueList) rowKey(i int) string {
	if i < len(l.lead) {
		return "problem\x00" + l.lead[i].Key
	}
	return issueKey(l.vis[i-len(l.lead)])
}

// issueAt is the issue under the cursor; false while the cursor is on a problem.
func (l *issueList) issueAt() (query.Issue, bool) {
	if i := l.vp.at() - len(l.lead); i >= 0 && i < len(l.vis) {
		return l.vis[i], true
	}
	return query.Issue{}, false
}

// problemAt is the problem under the cursor.
func (l *issueList) problemAt() (status.Problem, bool) {
	if i := l.vp.at(); i >= 0 && i < len(l.lead) {
		return l.lead[i], true
	}
	return status.Problem{}, false
}

// What a line of the list is besides a row.
const (
	hdProblems = iota + 1 // the heading of the problems
	hdTable               // the column heads of the issues
	hdProject             // the heading of a project's section
)

// planLine is one line of the list: a row, or a heading above a row.
type planLine struct {
	row  int // index in the list of rows, problems first
	head int // 0 for the row itself
}

// plan is the lines of the list in room lines, top to bottom. The headings are
// drawn again where a window starts, so that a row always has its heading in
// view; the window gets as small as the headings need.
func (l *issueList) plan(room int) ([]planLine, int) {
	room = max(room, 1)
	for r := room; ; r-- {
		start, end := l.vp.window(r)
		var out []planLine
		for i := start; i < end; i++ {
			j := i - len(l.lead)
			switch {
			case j < 0 && i == start:
				out = append(out, planLine{i, hdProblems})
			case j >= 0 && (i == start || j == 0):
				out = append(out, planLine{i, hdTable})
			}
			if j >= 0 && l.grouped && (i == start || j == 0 || rowProject(l.vis[j]) != rowProject(l.vis[j-1])) {
				out = append(out, planLine{i, hdProject})
			}
			out = append(out, planLine{i, 0})
		}
		if len(out) <= room || r <= 1 {
			return out, r
		}
	}
}

// fit tells the list how many lines it has; the window it keeps is the one plan draws.
func (l *issueList) fit(room int) {
	l.room = room
	l.vp.fit(room)
	_, r := l.plan(room)
	l.vp.fit(r)
}

// rowAtLine is the row drawn on line y of the list, where line 0 is the count
// line; -1 for a heading or nothing.
func (l *issueList) rowAtLine(y int) int {
	p, _ := l.plan(l.room)
	if y-1 >= 0 && y-1 < len(p) && p[y-1].head == 0 {
		return p[y-1].row
	}
	return -1
}

func (f *findingsState) refit(all, wide []query.Issue) {
	f.issueList.refit(all, wide)
	if d := f.det; d != nil {
		if i := slices.IndexFunc(f.vis, func(is query.Issue) bool { return is.ID == d.id }); i >= 0 {
			d.pos = i
		}
	}
}

func (m *app) toggleSelect() tea.Cmd {
	f := &m.fnd
	if len(f.vis) == 0 {
		return nil
	}
	key := issueKey(f.vis[f.vp.at()])
	if f.sel == nil {
		f.sel = map[string]bool{}
	}
	if f.sel[key] {
		delete(f.sel, key)
	} else {
		f.sel[key] = true
	}
	f.vp.move(1)
	return nil
}

// selectAll marks every issue in the list, or none when all are marked.
func (m *app) selectAll() tea.Cmd {
	f := &m.fnd
	all := len(f.sel) < len(f.vis)
	f.sel = map[string]bool{}
	if all {
		for _, is := range f.vis {
			f.sel[issueKey(is)] = true
		}
	}
	return nil
}

func (m *app) clearSelection() tea.Cmd {
	m.fnd.sel = nil
	return nil
}

// stepIssue opens the next or previous issue of the list, keeping the page
// open. An issue that left the list (it was just closed) leaves its place to
// the one that slid into it, which is the next.
func (m *app) stepIssue(dir int) tea.Cmd {
	d := m.fnd.det
	i := m.visibleIssue(d.project, d.id)
	to := i + dir
	if i < 0 {
		to = d.pos
		if dir < 0 {
			to--
		}
	}
	if to < 0 || to >= len(m.fnd.vis) {
		if dir > 0 {
			m.say("this is the last issue of the list")
		} else {
			m.say("this is the first issue of the list")
		}
		return nil
	}
	m.fnd.vp.to(to)
	return m.openIssueRow(m.fnd.vis[to])
}

// list is the issue list of the screen in front: the Overview has its own, every
// other screen that lists issues shows the Findings one.
func (m *app) list() *issueList {
	if m.scr == scrOverview {
		return &m.ovw.issueList
	}
	return &m.fnd.issueList
}

// refitLists filters both lists again after the issues, the scope or a filter changed.
func (m *app) refitLists() {
	all, wide := m.dataIssues(), m.wideIssues()
	m.fnd.refit(all, wide)
	m.ovw.refit(all, wide)
}

// noneText is what an empty list says: nothing is open, or nothing in the scope or the time filter.
func (m *app) noneText() string {
	in := ""
	if !m.tenant.all() {
		in = " in " + oneLine(m.tenantLabel())
	}
	switch {
	case !m.published.Any():
		return "Nothing open" + in + " published " + m.published.Label() + ". Press t for another period, 0 for any time."
	case in != "":
		return "Nothing open" + in + ". C chooses another context."
	}
	return "Nothing open. No open vulnerabilities to act on."
}

func (m *app) cycleSeverity() tea.Cmd {
	l := m.list()
	l.min = minCycle[(l.min.Rank()+1)%len(minCycle)] // the cycle is in rank order
	m.refitLists()
	m.say("minimum severity: " + minLabel(l.min))
	return nil
}

func (m *app) startFilter() tea.Cmd {
	l := m.list()
	l.filtering, l.back = true, 0
	l.in.set(l.text)
	return nil
}

func (m *app) clearFilter() tea.Cmd {
	l := m.list()
	l.filtering, l.text = false, ""
	m.refitLists()
	return nil
}

func (m *app) keepFilter() tea.Cmd {
	l := m.list()
	l.filtering = false
	if t := strings.TrimSpace(l.text); t != "" {
		l.hist = append(slices.DeleteFunc(l.hist, func(h string) bool { return h == t }), t)
		if len(l.hist) > 20 {
			l.hist = l.hist[len(l.hist)-20:]
		}
	}
	return nil
}

// recallFilter steps up (older) or down (newer) through the filters kept before.
func (m *app) recallFilter(older bool) {
	l := m.list()
	if l.back == 0 {
		l.typed = l.in.String()
	}
	switch {
	case older && l.back < len(l.hist):
		l.back++
	case !older && l.back > 0:
		l.back--
	default:
		return
	}
	if l.back == 0 {
		l.in.set(l.typed)
	} else {
		l.in.set(l.hist[len(l.hist)-l.back])
	}
	l.text = l.in.String()
	m.refitLists()
}

func bindFilter() binding {
	return binding{keys: ks("/"), help: "filter by words or fields such as severity:high", short: "filter", prio: 1, do: plain((*app).startFilter)}
}

func bindSeverity() binding {
	return binding{keys: ks("s"), help: "cycle the minimum severity: all, low+, medium+, high+, critical+", short: "severity", prio: 2, do: plain((*app).cycleSeverity)}
}

// bindClearFilter is esc on a list with a filter; except says when esc has another meaning.
func bindClearFilter(except func(m *app) bool) binding {
	return binding{keys: ks("esc"), help: "clear the filter", short: "clear filter", prio: 2,
		when: func(m *app) bool { return m.list().text != "" && !except(m) }, do: plain((*app).clearFilter)}
}

// togglePin pins the issue under the cursor to the top of its project's
// list, or unpins it.
func (m *app) togglePin() tea.Cmd {
	if len(m.fnd.vis) == 0 {
		return nil
	}
	is := m.fnd.vis[m.fnd.vp.at()]
	p, on := rowProject(is), is.Pinned.IsZero()
	return m.start("saving...", "pin "+is.ID+" "+p, reList|reDetail, nil, pinCmd(m.b, is.ID, p, on))
}

// openIssue opens the issue under the cursor.
func (m *app) openIssue() tea.Cmd {
	if len(m.fnd.vis) == 0 {
		return nil
	}
	return m.openIssueRow(m.fnd.vis[m.fnd.vp.at()])
}

// openIssueRow shows the page of a row of a list: the issue as it is in its project.
func (m *app) openIssueRow(is query.Issue) tea.Cmd {
	if m.tenant.all() { // an issue of the portfolio opens in its project
		m.setTenant(tenant{project: rowProject(is)}, true)
	}
	return m.openIssueIn(rowProject(is), is.ID)
}

// openIssueIn shows the page of an issue and reads it in the background. The
// page holds the rows of one project; without one it takes the context's.
func (m *app) openIssueIn(project, id string) tea.Cmd {
	f := m.tenant.filter()
	if project != "" {
		f = query.Filter{Project: project}
	}
	d := &detail{id: id, project: project, filter: f, loading: true, body: scrolling(), pos: m.visibleIssue(project, id)}
	m.fnd.det = d
	return m.start("loading "+oneLine(id)+"...", "show "+id+filterKey(f), 0, nil, detailCmd(m.b, id, f, d))
}

// clickIssue selects the issue drawn on the given body line, the count line
// being 0; a click on the selected one opens it.
func (m *app) clickIssue(line int) tea.Cmd {
	i := m.fnd.rowAtLine(line)
	switch {
	case i < 0:
		return nil
	case i == m.fnd.vp.at():
		return m.openIssue()
	}
	m.fnd.vp.to(i)
	return nil
}

// filterType feeds a key to the filter text and filters again.
func (m *app) filterType(k tea.KeyMsg) bool {
	l := m.list()
	used := l.in.key(k)
	l.text = l.in.String()
	m.refitLists()
	return used
}

func (m *app) findingsBody(w, h int) []string {
	if d := m.fnd.det; d != nil {
		if d.doc != nil {
			return d.doc.view(w, h)
		}
		return d.view(w, h)
	}
	return renderFindings(len(m.dataIssues()), &m.fnd.issueList, m.listView(), m.noneText(), m.data.monitored(), w, h)
}

// cvssCell is the base score with one decimal, or - when nothing scored it.
func cvssCell(is query.Issue) string {
	if is.CVSS <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f", is.CVSS)
}

func owners(is query.Issue) string {
	var out []string
	for _, t := range is.Targets {
		if o := oneLine(t.Owner); o != "" && !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}

// findingsRoom is the number of lines under the count line.
func findingsRoom(h int) int { return max(h-1, 1) }

// listView is what a list needs besides its rows: how to head the section of a
// project, and the time that ages are counted to.
type listView struct {
	heads func(project string, w int) string // nil: the rows are of one project
	now   time.Time
}

// listView is the view of the list for the context.
func (m *app) listView() listView {
	lv := listView{now: m.timeNow()}
	if m.tenant.multi() {
		lv.heads = func(project string, w int) string { return m.sectionHead(project, w) }
	}
	return lv
}

// sectionHead is the line above the rows of a project: its name, and what is
// open in it, also what the list leaves out.
func (m *app) sectionHead(project string, w int) string {
	l := m.list()
	c := l.secs[project]
	text := fmt.Sprintf("%s   %s, %s", m.projectLabelOf(project), plural(c.Issues, "open issue", "open issues"), plural(c.Findings, "finding", "findings"))
	if hi := c.BySev[4] + c.BySev[3]; hi > 0 {
		text += fmt.Sprintf(", critical + high %d", hi)
	}
	if c.ProdOpen > 0 {
		text += fmt.Sprintf(", in prod %d", c.ProdOpen)
	}
	if c.Overdue > 0 {
		text += fmt.Sprintf(", overdue %d", c.Overdue)
	}
	if l.per > 0 && c.Issues > l.per {
		text += fmt.Sprintf("   (the top %d are listed)", l.per)
	}
	return stHead.Render(trunc(text, w))
}

// problemRow is a problem in a list or a page, on one line of at most w cells:
// its level, its title and how long it has been there.
func problemRow(p status.Problem, now time.Time, w int) string {
	head := levelCell(p.Level, 9) + " "
	room := w - width(head)
	age := ""
	if a := query.Age(p.Since, now); !p.Since.IsZero() && a != "" {
		age = "for " + a
		room -= width(age) + 2
	}
	title := trunc(oneLine(p.Title), max(room, 1))
	if age == "" {
		return head + title
	}
	return head + pad(title, max(room, 1)) + "  " + stMuted.Render(age)
}

// renderFindings draws the table: a count line, then the lines the list plans
// around the cursor. total is the unfiltered count; none is what to say when nothing is open.
func renderFindings(total int, st *issueList, lv listView, none string, mon map[string][]model.Env, w, h int) []string {
	rows := st.vis
	info := fmt.Sprintf("%d of %d open issues   min severity: %s", len(rows), total, minLabel(st.min))
	if n := len(st.sel); n > 0 {
		info += fmt.Sprintf("   %d selected", n)
	}
	if s := st.sortLabel(); s != "" {
		info += "   sort: " + s
	}
	switch {
	case st.filtering:
		info += "   filter: " + st.in.view(30, true)
	case st.text != "":
		info += "   filter: " + oneLine(st.text)
	}
	if st.text != "" {
		if _, err := query.ParseSearch(st.text); err != nil {
			info += "   read as plain words: " + oneLine(err.Error())
		}
	}
	lines := []string{stMuted.Render(trunc(info, w))}

	idW := 10
	for _, is := range rows {
		idW = max(idW, min(width(oneLine(is.ID)), 20))
	}
	const sevW, cvssW, ageW, ownW = 8, 5, 18, 10 // age is the time since publication, then the date
	projW := 22
	showOwn, showProj := w >= 100, w >= 80
	fixed := 3 + sevW + 1 + cvssW + 1 + idW + 1 + ageW + 1
	if showProj {
		fixed += projW + 1
	}
	if showOwn {
		fixed += ownW + 1
	}
	titleW := max(w-fixed, 8)

	row := func(cells ...string) string { return strings.Join(cells, " ") }
	sh := st.sortHead
	head := []string{pad(sh("SEVERITY"), sevW), pad(sh("CVSS"), cvssW), pad(sh("ID"), idW), pad(pad(sh("AGE"), 7)+" REPORTED", ageW)}
	if showProj {
		head = append(head, pad(sh("OPEN IN"), projW))
	}
	if showOwn {
		head = append(head, pad(sh("OWNER"), ownW))
	}
	head = append(head, sh("TITLE"))

	plan, _ := st.plan(findingsRoom(h))
	for _, pl := range plan {
		i := pl.row
		switch pl.head {
		case hdProblems:
			lines = append(lines, stHead.Render(trunc(fmt.Sprintf("Needs attention first (%d): they stay until the cause is gone", len(st.lead)), w)))
			continue
		case hdTable:
			lines = append(lines, stHead.Render(trunc("   "+row(head...), w)))
			continue
		case hdProject:
			lines = append(lines, lv.heads(rowProject(rows[i-len(st.lead)]), w))
			continue
		}
		if i < len(st.lead) {
			text := problemRow(st.lead[i], lv.now, w-3)
			if i == st.vp.at() {
				lines = append(lines, stSel.Render(pad(" > "+escapes.ReplaceAllString(text, ""), w)))
			} else {
				lines = append(lines, "   "+text)
			}
			continue
		}
		is := rows[i-len(st.lead)]
		title := oneLine(is.Untrusted.Title)
		title = badges(is.Facts()) + title
		age := is.Age
		if age == "" {
			age = "-"
		}
		cells := func(sev string) []string {
			c := []string{sev, pad(cvssCell(is), cvssW), pad(oneLine(is.ID), idW), pad(pad(age, 7)+" "+day(is.Published), ageW)}
			if showProj {
				cell := pad(whereOpen(is, mon, projW), projW)
				if i != st.vp.at() {
					cell = emphasiseProd(cell)
				}
				c = append(c, cell)
			}
			if showOwn {
				c = append(c, pad(owners(is), ownW))
			}
			return append(c, trunc(title, titleW))
		}
		mark := " " // the first column marks the issues picked for a change of many
		if st.sel[issueKey(is)] {
			mark = "*"
		}
		if i == st.vp.at() {
			lines = append(lines, stSel.Render(pad(mark+"> "+row(cells(pad(sevWord(is.Severity), sevW))...), w)))
		} else {
			lines = append(lines, mark+"  "+row(cells(sevText(is.Severity, sevW))...))
		}
	}
	if len(rows) == 0 {
		msg := none
		if total > 0 {
			msg = "No issue matches the filter. Press s to lower the severity, / to change the text, = to change a field, esc to clear it."
		}
		lines = append(lines, "", msg)
	}
	return lines
}

// ---- detail ----

type detail struct {
	id      string
	loading bool
	err     error
	is      query.Issue
	det     *query.Detail // the fuller view of the same issue; nil until read
	md      string        // its report
	link    int           // the link selected in References, counted from 1; 0 for none
	doc     *docView      // the report or the evidence pack, shown over the page
	ex      *ops.Explanation
	exErr   string
	sel     viewport // the environment rows, followed by project and env
	body    viewport // the scrolling page
	lay     *detailLayout
	pos     int          // where the issue is, or was, in the list
	project string       // the project whose rows the page shows; empty while the context decides
	filter  query.Filter // what the page, its report and its evidence are read for
}

// filterKey tells the operations of one context from those of another, so that
// a read that is still running for the old one does not hold up the new one.
func filterKey(f query.Filter) string { return "\x00" + f.Vendor + "\x00" + f.Project }

func targetID(t query.Target) string { return t.Project + "/" + string(t.Env) }

func (m *app) detailLoaded(msg detailMsg) {
	d := m.fnd.det
	if d == nil || d.id != msg.id || (msg.page != nil && msg.page != d) {
		return
	}
	if msg.err != nil && !d.loading && d.err == nil {
		return // a refresh failed: the page on screen is still the latest there is
	}
	first := d.loading
	d.loading, d.err, d.lay = false, msg.err, nil
	if msg.err != nil {
		return
	}
	prev, _ := d.selectedLink()
	d.is, d.det, d.md, d.ex, d.exErr = msg.is, msg.det, msg.md, msg.ex, ""
	d.keepLink(prev)
	if d.doc != nil && d.doc.kind == docReport {
		d.doc.set(d.md)
	}
	if msg.exErr != nil {
		d.exErr = msg.exErr.Error()
	}
	slices.SortStableFunc(d.is.Targets, func(a, b query.Target) int {
		if c := strings.Compare(a.Project, b.Project); c != 0 {
			return c
		}
		return model.EnvCompare(a.Env, b.Env)
	})
	if first && d.sel.key == "" {
		d.sel.key = d.startRow()
	}
	d.sel.refit(len(d.is.Targets), func(i int) string { return targetID(d.is.Targets[i]) })
}

// startRow is the row the page starts on: the first prod-like environment,
// else the first row.
func (d *detail) startRow() string {
	var first string
	for _, t := range d.is.Targets {
		if model.IsProd(t.Env) {
			return targetID(t)
		}
		if first == "" {
			first = targetID(t)
		}
	}
	return first
}

// links are the links of the References section.
func (d *detail) links() []query.Link {
	if d.det == nil {
		return nil
	}
	return d.det.Links
}

// selectedLink is the link picked in References.
func (d *detail) selectedLink() (query.Link, bool) {
	if ls := d.links(); d.link >= 1 && d.link <= len(ls) {
		return ls[d.link-1], true
	}
	return query.Link{}, false
}

// keepLink puts the selection back on the link it was on after the page was
// read again, or drops it when the link is gone.
func (d *detail) keepLink(prev query.Link) {
	d.link = 0
	if prev.URL == "" {
		return
	}
	for i, l := range d.links() {
		if l.URL == prev.URL {
			d.link = i + 1
		}
	}
}

// stepLink selects the next or previous link; the first press picks the first
// (or the last, going back). It wraps around.
func (m *app) stepLink(dir int) tea.Cmd {
	d := m.fnd.det
	n := len(d.links())
	if n == 0 {
		m.say("this issue has no links")
		return nil
	}
	switch {
	case d.link == 0 && dir > 0:
		d.link = 1
	case d.link == 0:
		d.link = n
	default:
		d.link = (d.link-1+dir+n)%n + 1
	}
	d.revealLink()
	return nil
}

func (m *app) clearLink() tea.Cmd {
	m.fnd.det.link = 0
	return nil
}

func hasLink(m *app) bool {
	d := m.fnd.det
	if d == nil {
		return false
	}
	_, ok := d.selectedLink()
	return ok
}

// openLink shows the selected link in the browser.
func (m *app) openLink() tea.Cmd {
	l, ok := m.fnd.det.selectedLink()
	if !ok {
		return nil
	}
	return m.start("opening the link...", "open "+l.URL, 0, nil, openLinkCmd(m.sys, l.URL))
}

// copyLink puts the selected link on the clipboard.
func (m *app) copyLink() tea.Cmd {
	l, ok := m.fnd.det.selectedLink()
	if !ok {
		return nil
	}
	return m.start("copying the link...", "copy "+l.URL, 0, nil, copyLinkCmd(m.sys, l.URL))
}

// revealLink scrolls the page so that the whole selected link is visible.
func (d *detail) revealLink() {
	if d.lay == nil || d.link < 1 || d.link > len(d.lay.links) {
		return
	}
	r := d.lay.links[d.link-1]
	d.body.show(r.at + len(r.plain) - 1)
	d.body.show(r.at)
}

// reveal scrolls the page so that the selected environment row is visible.
func (d *detail) reveal() {
	if d.lay != nil && d.sel.at() >= 0 && d.sel.at() < len(d.lay.rows) {
		d.body.show(d.lay.rows[d.sel.at()].at)
	}
}

// detailMove is the movement of an issue: up and down pick the environment
// row, the other keys scroll the page.
func (m *app) detailMove(key string) bool {
	d := m.fnd.det
	switch key {
	case "up", "k", "down", "j":
		if !d.loading && len(d.is.Targets) > 0 {
			d.sel.handle(key)
			d.reveal()
		}
		return true
	case " ":
		key = "pgdown"
	}
	return d.body.handle(key)
}

// clickEnv selects the environment row or the link drawn on the given body
// line; a second click on the selected link opens it.
func (m *app) clickEnv(line int) tea.Cmd {
	d := m.fnd.det
	if d.lay == nil {
		return nil
	}
	start, _ := d.body.window(d.body.room)
	at := start + line
	for i, r := range d.lay.rows {
		if r.at == at {
			d.sel.to(i)
			return nil
		}
	}
	for i, r := range d.lay.links {
		if at >= r.at && at < r.at+len(r.plain) {
			if d.link == i+1 {
				return m.openLink()
			}
			d.link = i + 1
		}
	}
	return nil
}

// view is the visible part of the page. The page itself is laid out once per
// load and width; the selected row and link are only swapped in here.
func (d *detail) view(w, h int) []string {
	lay := d.layout(w)
	start, end := d.body.window(h)
	start, end = min(start, len(lay.lines)), min(end, len(lay.lines))
	out := slices.Clone(lay.lines[start:end])
	swap := func(r detailRow) {
		for j, l := range r.hl {
			if at := r.at + j; at >= start && at < end {
				out[at-start] = l
			}
		}
	}
	if i := d.sel.at(); i >= 0 && i < len(lay.rows) {
		swap(lay.rows[i])
	}
	if i := d.link - 1; i >= 0 && i < len(lay.links) {
		swap(lay.links[i])
	}
	return out
}

var tierBadge = map[priority.Tier]string{priority.TierPinned: "[PIN] ", priority.TierRecent: "[NEW] ", priority.TierKEV: "[KEV] "}

func badges(f priority.Facts) string {
	var b strings.Builder
	for _, t := range f.Tiers() {
		b.WriteString(tierBadge[t])
	}
	return b.String()
}
