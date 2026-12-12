package report

import (
	"fmt"
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/clipperhouse/displaywidth"
)

// kvPair is a label/value row for metadata grids and detail panels.
type kvPair struct {
	Label string
	Value string
	Raw   bool // if true, Value is already styled and safe
}

// metricCard is a compact stat tile used in dashboard overview strips.
type metricCard struct {
	Label  string
	Value  string
	Sub    string
	Accent color.Color
}

// tableColumn configures one column of a responsive terminal table.
type tableColumn struct {
	Header   string
	MinWidth int
	MaxWidth int
	Weight   int // relative weight for extra width distribution (0 = fixed to content/min)
	Align    lipgloss.Position
	Priority int  // lower stays visible at narrow widths (0 = always keep)
	Wrap     bool // wrap text instead of truncating
}

// renderBanner draws the branded LASA command/report header panel.
func (t uiTheme) renderBanner(title, version, badge string, meta []kvPair) string {
	safeTitle := Safe(title)
	safeVer := Safe(version)

	if t.plain {
		var b strings.Builder
		header := "LASA"
		if safeVer != "" {
			header += " " + safeVer
		}
		if safeTitle != "" {
			header += " - " + safeTitle
		}
		if badge != "" {
			header += " [" + strings.ToUpper(Safe(badge)) + "]"
		}
		b.WriteString(header + "\n")
		for _, m := range meta {
			val := Safe(m.Value)
			if m.Raw {
				val = m.Value
			}
			b.WriteString(fmt.Sprintf("  %-12s %s\n", Safe(m.Label)+":", val))
		}
		return strings.TrimRight(b.String(), "\n")
	}

	innerW := max(24, t.width-4)
	brandMark := t.styled(t.brand, true, "LASA")
	if safeVer != "" {
		brandMark += " " + t.styled(t.brandSub, true, safeVer)
	}
	titlePart := ""
	if safeTitle != "" {
		titlePart = t.styled(t.dim, false, " "+t.glyphs.Dot+" ") + t.styled(t.text, true, safeTitle)
	}
	leftHead := brandMark + titlePart
	rightHead := ""
	if badge != "" {
		rightHead = t.statusBadge(badge)
	}

	var topLine string
	if rightHead != "" && lipgloss.Width(leftHead)+lipgloss.Width(rightHead)+2 <= innerW {
		gap := innerW - lipgloss.Width(leftHead) - lipgloss.Width(rightHead)
		topLine = leftHead + strings.Repeat(" ", gap) + rightHead
	} else if rightHead != "" {
		topLine = wrapStyledText(leftHead, innerW) + "\n" + rightHead
	} else {
		topLine = wrapStyledText(leftHead, innerW)
	}

	lines := []string{topLine}
	if len(meta) > 0 {
		lines = append(lines, t.ruleLine(innerW))
		lines = append(lines, t.renderKVGrid(meta, innerW))
	}

	box := lipgloss.NewStyle().
		Border(t.panelBdr).
		Padding(0, 1).
		Width(t.width)
	if t.hasColor() {
		box = box.BorderForeground(t.borderStrong)
	}
	return box.Render(strings.Join(lines, "\n"))
}

// renderKVGrid arranges key-value pairs in two columns on wide terminals and
// one clean aligned column on narrow terminals.
func (t uiTheme) renderKVGrid(pairs []kvPair, width int) string {
	if len(pairs) == 0 {
		return ""
	}
	if width >= 76 && len(pairs) >= 4 {
		colW := (width - 3) / 2
		mid := (len(pairs) + 1) / 2
		left := t.renderKVList(pairs[:mid], colW)
		right := t.renderKVList(pairs[mid:], width-colW-3)
		sep := strings.Repeat(" ", 3)
		return lipgloss.JoinHorizontal(lipgloss.Top,
			lipgloss.NewStyle().Width(colW).Render(left),
			sep,
			lipgloss.NewStyle().Width(width-colW-3).Render(right),
		)
	}
	return t.renderKVList(pairs, width)
}

func (t uiTheme) renderKVList(pairs []kvPair, width int) string {
	labelW := 0
	for _, p := range pairs {
		if w := displaywidth.String(Safe(p.Label)); w > labelW {
			labelW = w
		}
	}
	if width < 36 {
		// Ultra-narrow: stack label over value so neither gets squeezed or overflows.
		var out []string
		for _, p := range pairs {
			out = append(out, t.styled(t.muted, true, truncateDisplay(Safe(p.Label), width)))
			if p.Raw {
				out = append(out, "  "+p.Value)
				continue
			}
			for _, line := range wrapLines(Safe(p.Value), max(8, width-2)) {
				out = append(out, "  "+t.styled(t.text, false, line))
			}
		}
		return strings.Join(out, "\n")
	}
	labelW = min(labelW, max(10, width/3))
	valW := max(10, width-labelW-2)

	var out []string
	for _, p := range pairs {
		lbl := padRight(truncateDisplay(Safe(p.Label), labelW), labelW)
		lblStyled := t.styled(t.muted, false, lbl)
		if p.Raw {
			out = append(out, lblStyled+"  "+p.Value)
			continue
		}
		valLines := wrapLines(Safe(p.Value), valW)
		for i, line := range valLines {
			if i == 0 {
				out = append(out, lblStyled+"  "+t.styled(t.text, false, line))
			} else {
				out = append(out, strings.Repeat(" ", labelW+2)+t.styled(t.text, false, line))
			}
		}
	}
	return strings.Join(out, "\n")
}

// renderPanel wraps content inside a titled bordered card (or indented section in plain mode).
func (t uiTheme) renderPanel(title, subtitle, body string, width int, borderColor color.Color) string {
	return t.renderPanelStyled(title, subtitle, body, width, borderColor, true)
}

func (t uiTheme) renderPanelStyled(title, subtitle, body string, width int, borderColor color.Color, upperTitle bool) string {
	if width <= 0 {
		width = t.width
	}
	safeTitle := Safe(title)
	displayTitle := safeTitle
	if upperTitle {
		displayTitle = strings.ToUpper(safeTitle)
	}
	safeSub := Safe(subtitle)
	if t.plain {
		var b strings.Builder
		if displayTitle != "" {
			b.WriteString(displayTitle)
			if safeSub != "" {
				b.WriteString(" (" + safeSub + ")")
			}
			b.WriteString("\n")
		}
		for _, line := range strings.Split(strings.TrimRight(body, "\n"), "\n") {
			b.WriteString("  " + line + "\n")
		}
		return strings.TrimRight(b.String(), "\n")
	}

	innerW := max(16, width-4)
	var parts []string
	if displayTitle != "" {
		headText := strings.Join(wrapLines(displayTitle, innerW), "\n")
		head := t.styled(t.brand, true, headText)
		if safeSub != "" {
			subWrapped := strings.Join(wrapLines(safeSub, innerW), "\n")
			sub := t.styled(t.muted, false, subWrapped)
			if !strings.Contains(headText, "\n") && !strings.Contains(subWrapped, "\n") && lipgloss.Width(head)+lipgloss.Width(sub)+2 <= innerW {
				gap := innerW - lipgloss.Width(head) - lipgloss.Width(sub)
				head += strings.Repeat(" ", gap) + sub
			} else {
				head += "\n" + sub
			}
		}
		parts = append(parts, head)
		parts = append(parts, t.ruleLine(innerW))
	}
	parts = append(parts, strings.TrimRight(body, "\n"))

	box := lipgloss.NewStyle().
		Border(t.panelBdr).
		Padding(0, 1).
		Width(width)
	if t.hasColor() {
		bc := borderColor
		if bc == nil {
			bc = t.border
		}
		box = box.BorderForeground(bc)
	}
	return box.Render(strings.Join(parts, "\n"))
}

// renderCallout renders a left-accented callout panel for warnings, gaps, or recommendations.
func (t uiTheme) renderCallout(title string, accent color.Color, lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	safeTitle := Safe(title)
	if t.plain {
		var b strings.Builder
		if safeTitle != "" {
			b.WriteString(strings.ToUpper(safeTitle) + ":\n")
		}
		for _, l := range lines {
			for _, wl := range wrapLines(l, max(12, t.width-4)) {
				b.WriteString("  - " + wl + "\n")
			}
		}
		return strings.TrimRight(b.String(), "\n")
	}

	innerW := max(16, t.width-2)
	var rendered []string
	if safeTitle != "" {
		for _, wl := range wrapLines(strings.ToUpper(safeTitle), innerW) {
			rendered = append(rendered, t.styled(accent, true, wl))
		}
	}
	for _, l := range lines {
		if visible(l) <= innerW {
			rendered = append(rendered, l)
		} else {
			rendered = append(rendered, wrapStyledText(l, innerW))
		}
	}
	box := lipgloss.NewStyle().
		Border(t.calloutBdr, false, false, false, true).
		PaddingLeft(1).
		Width(t.width)
	if t.hasColor() && accent != nil {
		box = box.BorderForeground(accent)
	}
	return box.Render(strings.Join(rendered, "\n"))
}

// renderMetricStrip renders a responsive row (or 2-row grid) of bordered stat cards.
func (t uiTheme) renderMetricStrip(cards []metricCard) string {
	if len(cards) == 0 {
		return ""
	}
	if t.plain {
		parts := make([]string, 0, len(cards))
		for _, c := range cards {
			s := fmt.Sprintf("%s=%s", Safe(c.Label), Safe(c.Value))
			if c.Sub != "" {
				s += " (" + Safe(c.Sub) + ")"
			}
			parts = append(parts, s)
		}
		return "Summary: " + strings.Join(parts, " | ")
	}

	// On ultra-narrow terminals (< 54 cols), show one clean compact Overview panel
	// instead of 5 tall stacked single-metric boxes.
	if t.width < 54 {
		innerW := max(16, t.width-4)
		var lines []string
		for _, c := range cards {
			accent := c.Accent
			if accent == nil {
				accent = t.text
			}
			val := t.styled(accent, true, Safe(c.Value))
			line := t.styled(t.muted, false, Safe(c.Label)+":") + " " + val
			if c.Sub != "" && lipgloss.Width(line)+displaywidth.String(Safe(c.Sub))+3 <= innerW {
				line += " " + t.styled(t.dim, false, "("+Safe(c.Sub)+")")
			}
			lines = append(lines, line)
		}
		return t.renderPanel("Overview", "", strings.Join(lines, "\n"), t.width, t.border)
	}

	perRow := len(cards)
	switch {
	case t.width < 88:
		perRow = 2
	case t.width < 116 && len(cards) > 4:
		perRow = 3
	}

	var rows []string
	for start := 0; start < len(cards); start += perRow {
		end := min(len(cards), start+perRow)
		chunk := cards[start:end]
		n := len(chunk)
		gap := 1
		cardW := (t.width - gap*(n-1)) / n
		rem := (t.width - gap*(n-1)) % n

		rendered := make([]string, 0, n)
		for i, c := range chunk {
			w := cardW
			if i < rem {
				w++
			}
			inner := max(8, w-4)
			lbl := t.styled(t.muted, false, truncateDisplay(strings.ToUpper(Safe(c.Label)), inner))
			accent := c.Accent
			if accent == nil {
				accent = t.text
			}
			val := t.styled(accent, true, truncateDisplay(Safe(c.Value), inner))
			content := lbl + "\n" + val
			if c.Sub != "" {
				content += "\n" + t.styled(t.dim, false, truncateDisplay(Safe(c.Sub), inner))
			}
			box := lipgloss.NewStyle().
				Border(t.panelBdr).
				Padding(0, 1).
				Width(w)
			if t.hasColor() {
				box = box.BorderForeground(t.border)
			}
			rendered = append(rendered, box.Render(content))
		}
		if len(rendered) == 1 {
			rows = append(rows, rendered[0])
		} else {
			joined := rendered[0]
			for i := 1; i < len(rendered); i++ {
				joined = lipgloss.JoinHorizontal(lipgloss.Top, joined, " ", rendered[i])
			}
			rows = append(rows, joined)
		}
	}
	return strings.Join(rows, "\n")
}

// renderBarChart renders a clean horizontal bar chart panel (e.g. severity distribution
// or priority factor breakdown).
type barRow struct {
	Label   string
	Value   int
	Max     int
	Display string
	Color   color.Color
}

func (t uiTheme) renderBarChart(rows []barRow, width int) string {
	if len(rows) == 0 {
		return ""
	}
	labelW := 0
	dispW := 0
	for _, r := range rows {
		if w := displaywidth.String(Safe(r.Label)); w > labelW {
			labelW = w
		}
		if w := displaywidth.String(Safe(r.Display)); w > dispW {
			dispW = w
		}
	}
	barW := width - labelW - dispW - 4
	if barW < 4 {
		barW = 4
	}
	barW = min(barW, 36)

	var out []string
	for _, r := range rows {
		lbl := padRight(Safe(r.Label), labelW)
		disp := padLeft(Safe(r.Display), dispW)
		maxVal := r.Max
		if maxVal <= 0 {
			maxVal = 1
		}
		filled := 0
		if r.Value > 0 {
			filled = (r.Value*barW + maxVal - 1) / maxVal
			if filled > barW {
				filled = barW
			}
			if filled < 1 {
				filled = 1
			}
		}
		empty := barW - filled
		bar := t.styled(r.Color, false, strings.Repeat(t.glyphs.BarFull, filled)) +
			t.styled(t.dim, false, strings.Repeat(t.glyphs.BarEmpty, empty))
		lblColor := r.Color
		if r.Value == 0 {
			lblColor = t.muted
		}
		out = append(out, t.styled(lblColor, r.Value > 0, lbl)+"  "+bar+"  "+t.styled(t.text, r.Value > 0, disp))
	}
	return strings.Join(out, "\n")
}

// renderTable draws a real responsive bordered table with exact grapheme widths,
// adaptive column dropping at narrow widths, and multi-line wrapping so critical
// finding meaning is never silently lost.
// Each row cell must already be safe; rawCells provides styled text when desired,
// while plainCells provides unstyled text for wrapping/measurement.
type tableRow struct {
	Plain  []string
	Styled []string // optional per-cell styled override (single-line badges)
}

func (t uiTheme) renderTable(cols []tableColumn, rows []tableRow, width int) string {
	if width <= 0 {
		width = t.width
	}
	if len(cols) == 0 {
		return ""
	}

	// Select active columns that fit within width, dropping highest Priority numbers first.
	active := make([]int, len(cols))
	for i := range cols {
		active[i] = i
	}
	minRequired := func(idxs []int) int {
		if len(idxs) == 0 {
			return 0
		}
		total := 1 // left border
		for _, idx := range idxs {
			total += cols[idx].MinWidth + 3 // 2 padding + right border
		}
		if t.plain {
			total = 0
			for i, idx := range idxs {
				if i > 0 {
					total += 2
				}
				total += cols[idx].MinWidth
			}
		}
		return total
	}
	for len(active) > 1 && minRequired(active) > width {
		dropPos := -1
		highestPrio := -1
		for pos, idx := range active {
			if cols[idx].Priority > highestPrio {
				highestPrio = cols[idx].Priority
				dropPos = pos
			}
		}
		if dropPos < 0 || highestPrio <= 0 {
			break
		}
		active = append(active[:dropPos], active[dropPos+1:]...)
	}

	// Compute desired width for each active column from headers + row contents.
	widths := make([]int, len(active))
	for i, idx := range active {
		w := max(cols[idx].MinWidth, displaywidth.String(Safe(cols[idx].Header)))
		for _, r := range rows {
			if idx < len(r.Plain) {
				if cw := displaywidth.String(r.Plain[idx]); cw > w {
					w = cw
				}
			}
			if idx < len(r.Styled) && r.Styled[idx] != "" {
				if sw := lipgloss.Width(r.Styled[idx]); sw > w {
					w = sw
				}
			}
		}
		if cols[idx].MaxWidth > 0 && w > cols[idx].MaxWidth {
			w = cols[idx].MaxWidth
		}
		widths[i] = w
	}

	overhead := 1 + len(active)*3
	if t.plain {
		overhead = max(0, (len(active)-1)*2)
	}
	avail := max(len(active)*4, width-overhead)

	// Fit widths into avail: either shrink flexible columns or distribute extra space.
	sumW := 0
	for _, w := range widths {
		sumW += w
	}
	if sumW > avail {
		excess := sumW - avail
		// Shrink columns with weight > 0 first, down to MinWidth.
		for pass := 0; pass < 2 && excess > 0; pass++ {
			for i, idx := range active {
				if pass == 0 && cols[idx].Weight == 0 {
					continue
				}
				floor := cols[idx].MinWidth
				if pass == 1 {
					floor = min(floor, 4)
				}
				if widths[i] > floor && excess > 0 {
					take := min(excess, widths[i]-floor)
					widths[i] -= take
					excess -= take
				}
			}
		}
	} else if sumW < avail {
		extra := avail - sumW
		totalWeight := 0
		for _, idx := range active {
			totalWeight += cols[idx].Weight
		}
		if totalWeight > 0 {
			for i, idx := range active {
				if cols[idx].Weight > 0 {
					add := (extra * cols[idx].Weight) / totalWeight
					if cols[idx].MaxWidth > 0 && widths[i]+add > cols[idx].MaxWidth {
						add = max(0, cols[idx].MaxWidth-widths[i])
					}
					widths[i] += add
				}
			}
		}
	}

	if t.plain {
		return t.renderPlainTable(cols, active, widths, rows)
	}

	// Build bordered Unicode/ASCII table.
	bdr := t.tableBdr
	bdrStyle := func(s string) string { return t.styled(t.border, false, s) }
	horiz := func(left, mid, right string) string {
		segs := make([]string, len(widths))
		for i, w := range widths {
			segs[i] = strings.Repeat(bdr.Top, w+2)
		}
		return bdrStyle(left + strings.Join(segs, mid) + right)
	}

	var out []string
	out = append(out, horiz(bdr.TopLeft, bdr.MiddleTop, bdr.TopRight))

	// Header row
	hdrCells := make([]string, len(active))
	for i, idx := range active {
		h := alignCell(truncateDisplay(strings.ToUpper(Safe(cols[idx].Header)), widths[i]), widths[i], cols[idx].Align)
		hdrCells[i] = " " + t.styled(t.brand, true, h) + " "
	}
	vBar := bdrStyle(bdr.Left)
	out = append(out, vBar+strings.Join(hdrCells, vBar)+vBar)
	out = append(out, horiz(bdr.MiddleLeft, bdr.Middle, bdr.MiddleRight))

	for rIdx, row := range rows {
		// Wrap each active cell to its column width.
		cellLines := make([][]string, len(active))
		maxLines := 1
		for i, idx := range active {
			plainVal := ""
			if idx < len(row.Plain) {
				plainVal = row.Plain[idx]
			}
			styledVal := ""
			if idx < len(row.Styled) {
				styledVal = row.Styled[idx]
			}
			if styledVal != "" && lipgloss.Width(styledVal) <= widths[i] {
				cellLines[i] = []string{alignStyledCell(styledVal, widths[i], cols[idx].Align)}
				continue
			}
			var wrapped []string
			if cols[idx].Wrap {
				wrapped = wrapLines(plainVal, widths[i])
			} else {
				wrapped = []string{truncateDisplay(plainVal, widths[i])}
			}
			if len(wrapped) == 0 {
				wrapped = []string{""}
			}
			formatted := make([]string, len(wrapped))
			for li, line := range wrapped {
				aligned := alignCell(line, widths[i], cols[idx].Align)
				if idx < len(row.Styled) && row.Styled[idx] != "" && li == 0 && len(wrapped) == 1 {
					formatted[li] = alignStyledCell(row.Styled[idx], widths[i], cols[idx].Align)
				} else {
					formatted[li] = t.styled(t.text, false, aligned)
				}
			}
			cellLines[i] = formatted
			if len(formatted) > maxLines {
				maxLines = len(formatted)
			}
		}

		for li := 0; li < maxLines; li++ {
			cells := make([]string, len(active))
			for i := range active {
				if li < len(cellLines[i]) {
					cells[i] = " " + cellLines[i][li] + " "
				} else {
					cells[i] = " " + strings.Repeat(" ", widths[i]) + " "
				}
			}
			out = append(out, vBar+strings.Join(cells, vBar)+vBar)
		}
		// Subtle separator between multi-line rows if needed, or clean tight rows.
		if maxLines > 1 && rIdx < len(rows)-1 {
			out = append(out, horiz(bdr.MiddleLeft, bdr.Middle, bdr.MiddleRight))
		}
	}

	out = append(out, horiz(bdr.BottomLeft, bdr.MiddleBottom, bdr.BottomRight))
	return strings.Join(out, "\n")
}

func (t uiTheme) renderPlainTable(cols []tableColumn, active, widths []int, rows []tableRow) string {
	var out []string
	hdr := make([]string, len(active))
	sep := make([]string, len(active))
	for i, idx := range active {
		hdr[i] = alignCell(truncateDisplay(strings.ToUpper(Safe(cols[idx].Header)), widths[i]), widths[i], cols[idx].Align)
		sep[i] = strings.Repeat("-", widths[i])
	}
	out = append(out, strings.TrimRight(strings.Join(hdr, "  "), " "))
	out = append(out, strings.Join(sep, "  "))

	for _, row := range rows {
		cellLines := make([][]string, len(active))
		maxLines := 1
		for i, idx := range active {
			plainVal := ""
			if idx < len(row.Plain) {
				plainVal = row.Plain[idx]
			}
			var wrapped []string
			if cols[idx].Wrap {
				wrapped = wrapLines(plainVal, widths[i])
			} else {
				wrapped = []string{truncateDisplay(plainVal, widths[i])}
			}
			if len(wrapped) == 0 {
				wrapped = []string{""}
			}
			cellLines[i] = wrapped
			if len(wrapped) > maxLines {
				maxLines = len(wrapped)
			}
		}
		for li := 0; li < maxLines; li++ {
			cells := make([]string, len(active))
			for i, idx := range active {
				val := ""
				if li < len(cellLines[i]) {
					val = cellLines[i][li]
				}
				cells[i] = alignCell(val, widths[i], cols[idx].Align)
			}
			out = append(out, strings.TrimRight(strings.Join(cells, "  "), " "))
		}
	}
	return strings.Join(out, "\n")
}

func padRight(s string, width int) string {
	w := displaywidth.String(s)
	if w >= width {
		return s
	}
	return s + strings.Repeat(" ", width-w)
}

func padLeft(s string, width int) string {
	w := displaywidth.String(s)
	if w >= width {
		return s
	}
	return strings.Repeat(" ", width-w) + s
}

func alignCell(s string, width int, align lipgloss.Position) string {
	w := displaywidth.String(s)
	if w >= width {
		return s
	}
	pad := width - w
	switch align {
	case lipgloss.Right:
		return strings.Repeat(" ", pad) + s
	case lipgloss.Center:
		left := pad / 2
		return strings.Repeat(" ", left) + s + strings.Repeat(" ", pad-left)
	default:
		return s + strings.Repeat(" ", pad)
	}
}

func alignStyledCell(s string, width int, align lipgloss.Position) string {
	w := lipgloss.Width(s)
	if w >= width {
		return s
	}
	pad := width - w
	switch align {
	case lipgloss.Right:
		return strings.Repeat(" ", pad) + s
	case lipgloss.Center:
		left := pad / 2
		return strings.Repeat(" ", left) + s + strings.Repeat(" ", pad-left)
	default:
		return s + strings.Repeat(" ", pad)
	}
}

func truncateDisplay(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if displaywidth.String(s) <= width {
		return s
	}
	if width <= 3 {
		return clipDisplay(s, width)
	}
	return clipDisplay(s, width-1) + "~"
}

func clipDisplay(s string, maxCols int) string {
	if maxCols <= 0 {
		return ""
	}
	var b strings.Builder
	used := 0
	iter := displaywidth.StringGraphemes(s)
	for iter.Next() {
		g := iter.Value()
		gw := iter.Width()
		if used+gw > maxCols {
			break
		}
		b.WriteString(g)
		used += gw
	}
	return b.String()
}

func wrapStyledText(s string, width int) string {
	if width <= 0 || lipgloss.Width(s) <= width {
		return s
	}
	return lipgloss.NewStyle().Width(width).Render(s)
}
