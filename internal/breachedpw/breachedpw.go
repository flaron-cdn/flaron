package breachedpw

import (
	"bufio"
	"embed"
	"strings"
	"sync"
)

//go:embed top100k.txt
var listFS embed.FS

var (
	once     sync.Once
	breached map[string]struct{}
	ranks    map[string]int
)

func load() {
	once.Do(func() {
		f, err := listFS.Open("top100k.txt")
		if err != nil {
			breached = make(map[string]struct{})
			ranks = make(map[string]int)
			return
		}
		defer func() { _ = f.Close() }()

		breached = make(map[string]struct{}, 100_000)
		ranks = make(map[string]int, 100_000)
		scanner := bufio.NewScanner(f)
		rank := 0
		for scanner.Scan() {
			pw := strings.TrimSpace(scanner.Text())
			if pw != "" {
				rank++
				lower := strings.ToLower(pw)
				breached[lower] = struct{}{}
				if _, exists := ranks[lower]; !exists {
					ranks[lower] = rank
				}
			}
		}
	})
}

// IsBreached returns true if the password appears in the top-100K breached
// password list. Comparison is case-insensitive.
func IsBreached(password string) bool {
	load()
	_, ok := breached[strings.ToLower(password)]
	return ok
}

// Rank returns the 1-based popularity rank of word in the top-100K breached
// password list (lower is more common). Comparison is case-insensitive.
func Rank(word string) (int, bool) {
	load()
	r, ok := ranks[strings.ToLower(word)]
	return r, ok
}

// Size returns the number of passwords in the breached list.
func Size() int {
	load()
	return len(breached)
}
