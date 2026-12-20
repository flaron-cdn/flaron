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
)

func load() {
	once.Do(func() {
		f, err := listFS.Open("top100k.txt")
		if err != nil {
			breached = make(map[string]struct{})
			return
		}
		defer func() { _ = f.Close() }()

		breached = make(map[string]struct{}, 100_000)
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			pw := strings.TrimSpace(scanner.Text())
			if pw != "" {
				breached[strings.ToLower(pw)] = struct{}{}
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

// Size returns the number of passwords in the breached list.
func Size() int {
	load()
	return len(breached)
}
