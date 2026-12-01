package symbolizationprocessor // import "github.com/rogercoll/symbolizationprocessor"

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// files finds the files behind the profiler's mappings, which name a file but
// carry no path: through the maps of a process that has the file mapped,
// remembered by build ID for when that process has exited.
type files struct {
	// procRoot is /proc, or a fake one in tests.
	procRoot  string
	byBuildID map[string]string
}

// path returns the file named name, with the given build ID, that process pid
// maps, or "" if it is unknown. maps caches the processes' maps for the
// current request.
func (f *files) path(name, buildID string, pid int64, maps map[int64][]string) string {
	if p, ok := f.byBuildID[buildID]; ok && buildID != "" {
		return p
	}
	paths, ok := maps[pid]
	if !ok {
		paths = f.mapped(pid)
		maps[pid] = paths
	}
	for _, p := range paths {
		if filepath.Base(p) == name {
			if buildID != "" {
				f.byBuildID[buildID] = p
			}
			return p
		}
	}
	return ""
}

// mapped returns the files process pid maps, or nothing once it has exited.
// shortcut: paths are as the process sees them, so files in containers are
// not found; prefix /proc/<pid>/root once containers are profiled.
func (f *files) mapped(pid int64) []string {
	maps, err := os.Open(filepath.Join(f.procRoot, strconv.FormatInt(pid, 10), "maps"))
	if err != nil {
		return nil
	}
	defer maps.Close()

	// Lines look like:
	// 7f1c2a000000-7f1c2a028000 r--p 00000000 103:01 4329 /usr/lib/libc.so.6
	var paths []string
	seen := make(map[string]bool)
	s := bufio.NewScanner(maps)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 6 || !strings.HasPrefix(fields[5], "/") || seen[fields[5]] {
			continue
		}
		seen[fields[5]] = true
		paths = append(paths, fields[5])
	}
	return paths
}
