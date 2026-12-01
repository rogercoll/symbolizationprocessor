package symbolizationprocessor

import (
	"context"
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.uber.org/zap"
)

// cBinary compiles a program with a function named target, with DWARF, and
// returns its path and target's ELF virtual address. The test binary itself
// has no symbol table under `go test`.
func cBinary(t *testing.T) (string, uint64) {
	dir := t.TempDir()
	src := filepath.Join(dir, "target.c")
	exe := filepath.Join(dir, "target")
	require.NoError(t, os.WriteFile(src, []byte(
		"__attribute__((noinline)) int target(int x) { return x * 3; }\n"+
			"int main(int c, char **v) { return target(c); }\n"), 0o600))
	out, err := exec.Command("cc", "-O1", "-g", "-o", exe, src).CombinedOutput()
	require.NoError(t, err, string(out))

	f, err := elf.Open(exe)
	require.NoError(t, err)
	defer f.Close()
	syms, err := f.Symbols()
	require.NoError(t, err)
	for _, sym := range syms {
		if sym.Name == "target" {
			return exe, sym.Value
		}
	}
	t.Fatal("no target symbol")
	return "", 0
}

// request is what the profiler sends for one sample of process 42 whose stack
// has target at pc and pc+1 and a [vdso] frame. Mappings name a file but
// carry no path.
func request(pc uint64) pprofile.Profiles {
	pd := pprofile.NewProfiles()
	dic := pd.Dictionary()
	dic.StringTable().Append("", "target", "[vdso]", "process.executable.build_id.gnu")
	dic.FunctionTable().AppendEmpty()
	dic.AttributeTable().AppendEmpty()
	attr := dic.AttributeTable().AppendEmpty()
	attr.SetKeyStrindex(3)
	attr.Value().SetStr("abc123")
	dic.MappingTable().AppendEmpty()
	m := dic.MappingTable().AppendEmpty()
	m.SetFilenameStrindex(1)
	m.AttributeIndices().Append(1)
	dic.MappingTable().AppendEmpty().SetFilenameStrindex(2)
	dic.LocationTable().AppendEmpty()
	for _, loc := range []struct {
		mapping int32
		address uint64
	}{{1, pc}, {1, pc + 1}, {2, 0x1000}} {
		l := dic.LocationTable().AppendEmpty()
		l.SetMappingIndex(loc.mapping)
		l.SetAddress(loc.address)
	}
	dic.StackTable().AppendEmpty()
	dic.StackTable().AppendEmpty().LocationIndices().Append(1, 2, 3)

	rp := pd.ResourceProfiles().AppendEmpty()
	rp.Resource().Attributes().PutInt("process.pid", 42)
	rp.ScopeProfiles().AppendEmpty().Profiles().AppendEmpty().Samples().AppendEmpty().SetStackIndex(1)
	return pd
}

func TestSymbolizesFromTheMappedFile(t *testing.T) {
	exe, pc := cBinary(t)
	proc := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(proc, "42"), 0o700))
	maps := filepath.Join(proc, "42", "maps")
	require.NoError(t, os.WriteFile(maps, []byte(
		"00400000-00401000 r-xp 00000000 103:01 4329 "+exe+"\n"+
			"7ffd1000-7ffd3000 r-xp 00000000 00:00 0 [vdso]\n"), 0o600))

	sink := new(consumertest.ProfilesSink)
	p, err := newSymbolizationProcessor(zap.NewNop(), sink)
	require.NoError(t, err)
	defer p.Shutdown(context.Background())
	p.files.procRoot = proc

	check := func(pd pprofile.Profiles) {
		dic := pd.Dictionary()
		locations := dic.LocationTable()
		first, second := locations.At(1).Lines(), locations.At(2).Lines()
		require.Positive(t, first.Len())
		fn := dic.FunctionTable().At(int(first.At(first.Len() - 1).FunctionIndex()))
		require.Equal(t, "target", dic.StringTable().At(int(fn.NameStrindex())))
		require.Equal(t, "target.c", filepath.Base(dic.StringTable().At(int(fn.FilenameStrindex()))))
		// Both addresses are in target: one function entry, and its name
		// reuses the mapping's "target" string.
		require.Equal(t, first.At(first.Len()-1).FunctionIndex(), second.At(second.Len()-1).FunctionIndex())
		names := 0
		for _, s := range dic.StringTable().All() {
			if s == "target" {
				names++
			}
		}
		require.Equal(t, 1, names)
		// Pseudo-mappings are left alone.
		require.Zero(t, locations.At(3).Lines().Len())
	}

	pd := request(pc)
	require.NoError(t, p.ConsumeProfiles(context.Background(), pd))
	check(pd)

	// Once the process has exited, its files are still known by build ID.
	require.NoError(t, os.Remove(maps))
	pd = request(pc)
	require.NoError(t, p.ConsumeProfiles(context.Background(), pd))
	check(pd)
	require.Len(t, sink.AllProfiles(), 2)
}
