package pwstrength

import (
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/flaron-cdn/flaron/internal/breachedpw"
)

const (
	maxAnalyzeRunes = 128
	minDictLen      = 4
	minUserTokLen   = 3
	minRepeatRun    = 3
	minSeqLen       = 3
	minSpatialLen   = 3
)

// ClassCounts holds rune counts across the four character classes plus total rune length.
type ClassCounts struct {
	Upper   int `json:"upper"`
	Lower   int `json:"lower"`
	Digit   int `json:"digit"`
	Special int `json:"special"`
	Length  int `json:"length"`
}

// Match records a detected pattern span [I..J] (inclusive rune indices) and its guess estimate.
type Match struct {
	Pattern string
	Token   string
	I, J    int
	Guesses float64
}

// Result is the output of Evaluate, carrying canonical 0..4 score and actionable feedback.
type Result struct {
	Score        int
	Guesses      float64
	Log10Guesses float64
	Warning      string
	Suggestions  []string
	Matches      []Match
	CharClasses  ClassCounts
}

// CountCharClasses counts runes belonging to upper, lower, digit, and special classes.
func CountCharClasses(password string) ClassCounts {
	var cc ClassCounts
	for _, r := range password {
		cc.Length++
		switch {
		case unicode.IsUpper(r):
			cc.Upper++
		case unicode.IsLower(r):
			cc.Lower++
		case unicode.IsDigit(r):
			cc.Digit++
		case unicode.IsPrint(r) && !unicode.IsSpace(r):
			cc.Special++
		}
	}
	return cc
}

// Evaluate scores password on a 0..4 scale using a zxcvbn-inspired minimum-guess
// DP over ranked dictionary, user-context, repeat, sequence, spatial/keyboard,
// date/year, and brute-force matchers. Analysis is bounded to 128 runes so
// adversarial long inputs remain strictly O(1) bounded.
func Evaluate(password string, userInputs []string) Result {
	cc := CountCharClasses(password)
	if cc.Length == 0 {
		return Result{
			Score:       0,
			Guesses:     1,
			CharClasses: cc,
			Suggestions: []string{"Use a few words, or a mix of letters, digits, and symbols."},
		}
	}

	runes := []rune(password)
	tailCount := 0
	if len(runes) > maxAnalyzeRunes {
		tailCount = len(runes) - maxAnalyzeRunes
		runes = runes[:maxAnalyzeRunes]
	}

	userDict := buildUserContextTokens(userInputs)
	matches := collectMatches(runes, userDict)
	bestSeq, guesses := mostGuessableMatchSequence(runes, matches, cc)

	if tailCount > 0 {
		card := charsetCardinality(cc)
		guesses *= math.Pow(card, float64(tailCount))
	}
	if guesses < 1 {
		guesses = 1
	}
	if math.IsInf(guesses, 0) || math.IsNaN(guesses) {
		guesses = 1e30
	}

	log10G := math.Log10(guesses)
	score := guessesToScore(log10G)
	warning, suggestions := buildFeedback(score, bestSeq, cc)

	return Result{
		Score:        score,
		Guesses:      guesses,
		Log10Guesses: log10G,
		Warning:      warning,
		Suggestions:  suggestions,
		Matches:      bestSeq,
		CharClasses:  cc,
	}
}

func guessesToScore(log10G float64) int {
	switch {
	case log10G < 3:
		return 0
	case log10G < 6:
		return 1
	case log10G < 8:
		return 2
	case log10G < 10:
		return 3
	default:
		return 4
	}
}

func charsetCardinality(cc ClassCounts) float64 {
	card := 0.0
	if cc.Lower > 0 {
		card += 26
	}
	if cc.Upper > 0 {
		card += 26
	}
	if cc.Digit > 0 {
		card += 10
	}
	if cc.Special > 0 {
		card += 33
	}
	if card == 0 {
		card = 10
	}
	return card
}

func spanCardinality(runes []rune) float64 {
	var cc ClassCounts
	for _, r := range runes {
		switch {
		case unicode.IsUpper(r):
			cc.Upper++
		case unicode.IsLower(r):
			cc.Lower++
		case unicode.IsDigit(r):
			cc.Digit++
		case unicode.IsPrint(r) && !unicode.IsSpace(r):
			cc.Special++
		default:
			cc.Special++
		}
	}
	return charsetCardinality(cc)
}

func collectMatches(runes []rune, userDict map[string]int) []Match {
	var out []Match
	out = append(out, matchDictionaryAndL33t(runes, userDict)...)
	out = append(out, matchRepeats(runes)...)
	out = append(out, matchSequences(runes)...)
	out = append(out, matchSpatial(runes)...)
	out = append(out, matchDatesAndYears(runes)...)
	return out
}

// --- 1. User-context token builder ---

func buildUserContextTokens(userInputs []string) map[string]int {
	dict := make(map[string]int)
	rank := 0
	for _, raw := range userInputs {
		parts := strings.FieldsFunc(strings.ToLower(raw), func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r)
		})
		for _, tok := range parts {
			if utf8.RuneCountInString(tok) < minUserTokLen {
				continue
			}
			if _, exists := dict[tok]; !exists {
				rank++
				if rank > 10 {
					rank = 10
				}
				dict[tok] = rank
			}
		}
	}
	return dict
}

// --- 2. Dictionary + reversed + l33t matcher ---

var l33tMap = map[rune][]rune{
	'@': {'a'},
	'4': {'a'},
	'3': {'e'},
	'1': {'i', 'l'},
	'!': {'i', 'l'},
	'0': {'o'},
	'$': {'s'},
	'5': {'s'},
	'7': {'t'},
	'+': {'t'},
	'8': {'b'},
	'9': {'g'},
}

func matchDictionaryAndL33t(runes []rune, userDict map[string]int) []Match {
	n := len(runes)
	var out []Match
	maxLen := 32
	if n < maxLen {
		maxLen = n
	}

	for i := 0; i < n; i++ {
		limit := i + maxLen
		if limit > n {
			limit = n
		}
		for j := i + minUserTokLen - 1; j < limit; j++ {
			sub := runes[i : j+1]
			token := string(sub)
			lower := strings.ToLower(token)
			l := j - i + 1

			// User-context match (rank 1..10, highest priority).
			if r, ok := userDict[lower]; ok {
				g := float64(r) * uppercaseMultiplier(sub)
				out = append(out, Match{Pattern: "user_context", Token: token, I: i, J: j, Guesses: g})
				continue
			}
			if l < minDictLen {
				continue
			}

			// Direct ranked dictionary match.
			if r, ok := breachedpw.Rank(lower); ok {
				g := float64(r) * uppercaseMultiplier(sub)
				out = append(out, Match{Pattern: "dictionary", Token: token, I: i, J: j, Guesses: g})
				continue
			}

			// Reversed dictionary match.
			rev := reverseString(lower)
			if r, ok := breachedpw.Rank(rev); ok {
				g := float64(r) * 2 * uppercaseMultiplier(sub)
				out = append(out, Match{Pattern: "dictionary_rev", Token: token, I: i, J: j, Guesses: g})
				continue
			}

			// L33t substitution (up to 2 distinct substituted symbols to stay fast).
			if unl33t, subs, ok := findBestL33tMatch(lower, userDict); ok {
				if r, uok := userDict[unl33t]; uok {
					mult := math.Pow(2, float64(subs))
					g := float64(r) * mult * uppercaseMultiplier(sub)
					out = append(out, Match{Pattern: "user_context", Token: token, I: i, J: j, Guesses: g})
				} else if r, rok := breachedpw.Rank(unl33t); rok {
					mult := math.Pow(2, float64(subs))
					g := float64(r) * mult * uppercaseMultiplier(sub)
					out = append(out, Match{Pattern: "l33t", Token: token, I: i, J: j, Guesses: g})
				}
			}
		}
	}
	return out
}

func findBestL33tMatch(lower string, userDict map[string]int) (string, int, bool) {
	// Collect distinct l33t characters present in lower (cap at 2 to prevent blowup).
	var subChars []rune
	seen := make(map[rune]struct{})
	for _, r := range lower {
		if _, ok := l33tMap[r]; ok {
			if _, dup := seen[r]; !dup {
				seen[r] = struct{}{}
				subChars = append(subChars, r)
				if len(subChars) > 2 {
					return "", 0, false
				}
			}
		}
	}
	if len(subChars) == 0 {
		return "", 0, false
	}

	var candidates []string
	var expand func(idx int, cur string)
	expand = func(idx int, cur string) {
		if idx == len(subChars) {
			candidates = append(candidates, cur)
			return
		}
		ch := subChars[idx]
		for _, rep := range l33tMap[ch] {
			expand(idx+1, strings.ReplaceAll(cur, string(ch), string(rep)))
		}
	}
	expand(0, lower)

	for _, c := range candidates {
		if _, ok := userDict[c]; ok {
			return c, len(subChars), true
		}
	}
	for _, c := range candidates {
		if _, ok := breachedpw.Rank(c); ok {
			return c, len(subChars), true
		}
	}
	return "", 0, false
}

func uppercaseMultiplier(sub []rune) float64 {
	if len(sub) == 0 {
		return 1
	}
	upperCount := 0
	lowerCount := 0
	for _, r := range sub {
		if unicode.IsUpper(r) {
			upperCount++
		} else if unicode.IsLower(r) {
			lowerCount++
		}
	}
	if upperCount == 0 {
		return 1
	}
	if lowerCount == 0 {
		// ALLCAPS
		return 2
	}
	if unicode.IsUpper(sub[0]) && upperCount == 1 {
		// TitleCase
		return 2
	}
	// Mixed case approximation (capped).
	total := upperCount + lowerCount
	if total > 12 {
		total = 12
	}
	k := upperCount
	if total-k < k {
		k = total - k
	}
	return math.Min(1024, binomial(total, k))
}

func binomial(n, k int) float64 {
	if k <= 0 || k >= n {
		return 1
	}
	res := 1.0
	for i := 1; i <= k; i++ {
		res = res * float64(n-k+i) / float64(i)
	}
	return res
}

func reverseString(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

// --- 3. Repeat matcher ---

func matchRepeats(runes []rune) []Match {
	n := len(runes)
	var out []Match

	// Single-char runs >= 3.
	for i := 0; i < n; {
		j := i + 1
		for j < n && runes[j] == runes[i] {
			j++
		}
		if j-i >= minRepeatRun {
			length := j - i
			out = append(out, Match{
				Pattern: "repeat",
				Token:   string(runes[i:j]),
				I:       i,
				J:       j - 1,
				Guesses: 10 * float64(length),
			})
		}
		i = j
	}

	// Repeated multi-char substrings (e.g., abcabc, ab12ab12).
	for i := 0; i < n; i++ {
		maxPat := (n - i) / 2
		if maxPat > 16 {
			maxPat = 16
		}
		for patLen := 2; patLen <= maxPat; patLen++ {
			pat := runes[i : i+patLen]
			repeats := 1
			pos := i + patLen
			for pos+patLen <= n && runesEqual(runes[pos:pos+patLen], pat) {
				repeats++
				pos += patLen
			}
			if repeats >= 2 {
				base := math.Pow(spanCardinality(pat), float64(patLen))
				if base > 1e6 {
					base = 1e6
				}
				out = append(out, Match{
					Pattern: "repeat",
					Token:   string(runes[i:pos]),
					I:       i,
					J:       pos - 1,
					Guesses: base * float64(repeats),
				})
			}
		}
	}
	return out
}

func runesEqual(a, b []rune) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// --- 4. Sequence matcher (delta ±1, ±2) ---

func matchSequences(runes []rune) []Match {
	n := len(runes)
	if n < minSeqLen {
		return nil
	}
	var out []Match
	i := 0
	for i < n-1 {
		delta := runes[i+1] - runes[i]
		if (delta == 1 || delta == -1 || delta == 2 || delta == -2) && isSeqChar(runes[i]) && isSeqChar(runes[i+1]) {
			j := i + 2
			for j < n && isSeqChar(runes[j]) && runes[j]-runes[j-1] == delta {
				j++
			}
			if j-i >= minSeqLen {
				base := 4.0
				if unicode.IsDigit(runes[i]) {
					base = 10
				} else if unicode.IsLetter(runes[i]) {
					base = 26
				}
				g := base * float64(j-i)
				if delta < 0 {
					g *= 2
				}
				out = append(out, Match{
					Pattern: "sequence",
					Token:   string(runes[i:j]),
					I:       i,
					J:       j - 1,
					Guesses: g,
				})
				i = j - 1
				continue
			}
		}
		i++
	}
	return out
}

func isSeqChar(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

// --- 5. Spatial / keyboard-walk matcher (QWERTY + numpad) ---

var (
	qwertyAdj map[rune][]rune
	numpadAdj map[rune][]rune
)

func init() {
	qwertyRows := [][]string{
		{"`~", "1!", "2@", "3#", "4$", "5%", "6^", "7&", "8*", "9(", "0)", "-_", "=+"},
		{"", "qQ", "wW", "eE", "rR", "tT", "yY", "uU", "iI", "oO", "pP", "[{", "]}", "\\|"},
		{"", "aA", "sS", "dD", "fF", "gG", "hH", "jJ", "kK", "lL", ";:", "'\""},
		{"", "zZ", "xX", "cC", "vV", "bB", "nN", "mM", ",<", ".>", "/?"},
	}
	qwertyAdj = buildKeyboardAdj(qwertyRows)

	numpadRows := [][]string{
		{"", "/", "*", "-"},
		{"7", "8", "9", "+"},
		{"4", "5", "6", ""},
		{"1", "2", "3", ""},
		{"0", "", ".", ""},
	}
	numpadAdj = buildKeyboardAdj(numpadRows)
}

func buildKeyboardAdj(rows [][]string) map[rune][]rune {
	type pos struct{ r, c int }
	coords := make(map[pos][]rune)
	for r, row := range rows {
		for c, cell := range row {
			if cell == "" {
				continue
			}
			for _, ch := range cell {
				coords[pos{r, c}] = append(coords[pos{r, c}], ch)
			}
		}
	}
	adj := make(map[rune][]rune)
	for p, chars := range coords {
		for dr := -1; dr <= 1; dr++ {
			for dc := -1; dc <= 1; dc++ {
				if dr == 0 && dc == 0 {
					continue
				}
				neighbors := coords[pos{p.r + dr, p.c + dc}]
				if len(neighbors) == 0 {
					continue
				}
				for _, ch := range chars {
					adj[ch] = append(adj[ch], neighbors...)
				}
			}
		}
	}
	return adj
}

func matchSpatial(runes []rune) []Match {
	var out []Match
	out = append(out, matchSpatialGraph(runes, qwertyAdj, 94)...)
	out = append(out, matchSpatialGraph(runes, numpadAdj, 14)...)
	return out
}

func matchSpatialGraph(runes []rune, adj map[rune][]rune, startingKeys float64) []Match {
	n := len(runes)
	var out []Match
	i := 0
	for i < n-1 {
		j := i + 1
		turns := 1
		lastDir := 0
		for j < n {
			prev := runes[j-1]
			cur := runes[j]
			if !isAdj(adj, prev, cur) {
				break
			}
			dir := int(cur) - int(prev)
			if j > i+1 && dir != lastDir {
				turns++
			}
			lastDir = dir
			j++
		}
		length := j - i
		if length >= minSpatialLen {
			avgDegree := 4.5
			g := startingKeys * math.Pow(avgDegree, float64(turns)) * float64(length)
			if hasShifted(runes[i:j]) {
				g *= 2
			}
			out = append(out, Match{
				Pattern: "spatial",
				Token:   string(runes[i:j]),
				I:       i,
				J:       j - 1,
				Guesses: g,
			})
			i = j - 1
			continue
		}
		i++
	}
	return out
}

func isAdj(adj map[rune][]rune, a, b rune) bool {
	for _, n := range adj[a] {
		if n == b {
			return true
		}
	}
	return false
}

func hasShifted(runes []rune) bool {
	for _, r := range runes {
		if unicode.IsUpper(r) || strings.ContainsRune(`~!@#$%^&*()_+{}|:"<>?`, r) {
			return true
		}
	}
	return false
}

// --- 6. Date & year matcher ---

func matchDatesAndYears(runes []rune) []Match {
	n := len(runes)
	var out []Match

	for i := 0; i < n; i++ {
		// 4-digit year 1900..2099
		if i+4 <= n && allDigits(runes[i:i+4]) {
			y := digitsToInt(runes[i : i+4])
			if y >= 1900 && y <= 2099 {
				out = append(out, Match{
					Pattern: "date",
					Token:   string(runes[i : i+4]),
					I:       i,
					J:       i + 3,
					Guesses: 200,
				})
			}
		}
		// 6-digit MMDDYY / DDMMYY
		if i+6 <= n && allDigits(runes[i:i+6]) {
			if validDayMonth(digitsToInt(runes[i:i+2]), digitsToInt(runes[i+2:i+4])) {
				out = append(out, Match{
					Pattern: "date",
					Token:   string(runes[i : i+6]),
					I:       i,
					J:       i + 5,
					Guesses: 365 * 100,
				})
			}
		}
		// 8-digit DDMMYYYY / YYYYMMDD
		if i+8 <= n && allDigits(runes[i:i+8]) {
			y1 := digitsToInt(runes[i : i+4])
			y2 := digitsToInt(runes[i+4 : i+8])
			if (y1 >= 1900 && y1 <= 2099 && validDayMonth(digitsToInt(runes[i+4:i+6]), digitsToInt(runes[i+6:i+8]))) ||
				(y2 >= 1900 && y2 <= 2099 && validDayMonth(digitsToInt(runes[i:i+2]), digitsToInt(runes[i+2:i+4]))) {
				out = append(out, Match{
					Pattern: "date",
					Token:   string(runes[i : i+8]),
					I:       i,
					J:       i + 7,
					Guesses: 365 * 200,
				})
			}
		}
		// Separated YYYY-MM-DD / DD/MM/YYYY (length 10)
		if i+10 <= n {
			sep := runes[i+4]
			if (sep == '-' || sep == '/' || sep == '.') && runes[i+7] == sep &&
				allDigits(runes[i:i+4]) && allDigits(runes[i+5:i+7]) && allDigits(runes[i+8:i+10]) {
				y := digitsToInt(runes[i : i+4])
				if y >= 1900 && y <= 2099 && validDayMonth(digitsToInt(runes[i+5:i+7]), digitsToInt(runes[i+8:i+10])) {
					out = append(out, Match{
						Pattern: "date",
						Token:   string(runes[i : i+10]),
						I:       i,
						J:       i + 9,
						Guesses: 365 * 200 * 4,
					})
				}
			}
			sep2 := runes[i+2]
			if (sep2 == '-' || sep2 == '/' || sep2 == '.') && runes[i+5] == sep2 &&
				allDigits(runes[i:i+2]) && allDigits(runes[i+3:i+5]) && allDigits(runes[i+6:i+10]) {
				y := digitsToInt(runes[i+6 : i+10])
				if y >= 1900 && y <= 2099 && validDayMonth(digitsToInt(runes[i:i+2]), digitsToInt(runes[i+3:i+5])) {
					out = append(out, Match{
						Pattern: "date",
						Token:   string(runes[i : i+10]),
						I:       i,
						J:       i + 9,
						Guesses: 365 * 200 * 4,
					})
				}
			}
		}
	}
	return out
}

func allDigits(rs []rune) bool {
	for _, r := range rs {
		if r < '0' || r > '9' {
			return false
		}
	}
	return len(rs) > 0
}

func digitsToInt(rs []rune) int {
	v := 0
	for _, r := range rs {
		v = v*10 + int(r-'0')
	}
	return v
}

func validDayMonth(a, b int) bool {
	return (a >= 1 && a <= 12 && b >= 1 && b <= 31) || (b >= 1 && b <= 12 && a >= 1 && a <= 31)
}

// --- 7. Minimum-guess DP ---

func mostGuessableMatchSequence(runes []rune, matches []Match, cc ClassCounts) ([]Match, float64) {
	n := len(runes)
	byEnd := make([][]Match, n)
	for _, m := range matches {
		if m.J >= 0 && m.J < n {
			byEnd[m.J] = append(byEnd[m.J], m)
		}
	}

	// dp[k] = minimum guess cost to cover runes[0..k] inclusive.
	dp := make([]float64, n)
	back := make([]Match, n)
	card := charsetCardinality(cc)

	for k := 0; k < n; k++ {
		// Brute-force covering runes[0..k]
		best := math.Pow(card, float64(k+1))
		bestM := Match{Pattern: "bruteforce", Token: string(runes[0 : k+1]), I: 0, J: k, Guesses: best}

		// Brute-force tail extending dp[i-1]
		for i := 1; i <= k; i++ {
			bfG := math.Pow(spanCardinality(runes[i:k+1]), float64(k-i+1))
			// Small multiplier penalizes mixing arbitrary spans.
			cand := dp[i-1] * bfG * 2
			if cand < best {
				best = cand
				bestM = Match{Pattern: "bruteforce", Token: string(runes[i : k+1]), I: i, J: k, Guesses: bfG}
			}
		}

		// Pattern matches ending at k.
		for _, m := range byEnd[k] {
			g := m.Guesses
			if g < 10 {
				g = 10
			}
			var cand float64
			if m.I == 0 {
				cand = g
			} else {
				cand = dp[m.I-1] * g * 2
			}
			if cand < best {
				best = cand
				bestM = m
			}
		}

		dp[k] = best
		back[k] = bestM
	}

	var seq []Match
	for k := n - 1; k >= 0; {
		m := back[k]
		seq = append(seq, m)
		k = m.I - 1
	}
	for i, j := 0, len(seq)-1; i < j; i, j = i+1, j-1 {
		seq[i], seq[j] = seq[j], seq[i]
	}
	return seq, dp[n-1]
}

// --- Feedback ---

func buildFeedback(score int, matches []Match, cc ClassCounts) (string, []string) {
	if score >= 3 {
		return "", nil
	}
	var warning string
	var sugg []string
	addSugg := func(s string) {
		for _, e := range sugg {
			if e == s {
				return
			}
		}
		sugg = append(sugg, s)
	}

	for _, m := range matches {
		switch m.Pattern {
		case "user_context":
			if warning == "" {
				warning = "Avoid using your username, email, or site name in your password"
			}
		case "dictionary", "dictionary_rev":
			if warning == "" {
				warning = "Avoid common words or leaked passwords"
			}
		case "l33t":
			if warning == "" {
				warning = "Predictable character substitutions like '@' for 'a' are easy to guess"
			}
		case "repeat":
			if warning == "" {
				warning = "Avoid repeating characters or patterns"
			}
		case "sequence":
			if warning == "" {
				warning = "Avoid sequential characters like '1234' or 'abcd'"
			}
		case "spatial":
			if warning == "" {
				warning = "Avoid straight keyboard patterns like 'qwerty'"
			}
		case "date":
			if warning == "" {
				warning = "Avoid dates or years that are easy to guess"
			}
		}
	}
	if cc.Length < DefaultMinLength {
		addSugg("Add another word or two for extra length.")
	}
	if warning != "" {
		addSugg("Combine a few unrelated words, or mix uppercase, digits, and symbols.")
	} else {
		addSugg("Use a longer passphrase of unrelated words or more character variety.")
	}
	return warning, sugg
}
