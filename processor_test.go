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

// binary compiles src with compiler (cc or c++), with DWARF, into a file
// named target, and returns its path and the ELF virtual address of symbol.
// The test binary itself has no symbol table under `go test`.
func binary(t *testing.T, compiler, src, symbol string) (string, uint64) {
	dir := t.TempDir()
	file := filepath.Join(dir, "target.c")
	if compiler == "c++" {
		file += "c"
	}
	exe := filepath.Join(dir, "target")
	require.NoError(t, os.WriteFile(file, []byte(src), 0o600))
	out, err := exec.Command(compiler, "-O1", "-g", "-o", exe, file).CombinedOutput()
	require.NoError(t, err, string(out))

	f, err := elf.Open(exe)
	require.NoError(t, err)
	defer f.Close()
	syms, err := f.Symbols()
	require.NoError(t, err)
	for _, sym := range syms {
		if sym.Name == symbol {
			return exe, sym.Value
		}
	}
	t.Fatalf("no %s symbol", symbol)
	return "", 0
}

// cBinary is a C program with a function named target.
func cBinary(t *testing.T) (string, uint64) {
	return binary(t, "cc",
		"__attribute__((noinline)) int target(int x) { return x * 3; }\n"+
			"int main(int c, char **v) { return target(c); }\n", "target")
}

// fakeProc is a /proc where process 42 maps exe.
func fakeProc(t *testing.T, exe string) string {
	proc := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(proc, "42"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(proc, "42", "maps"), []byte(
		"00400000-00401000 r-xp 00000000 103:01 4329 "+exe+"\n"+
			"7ffd1000-7ffd3000 r-xp 00000000 00:00 0 [vdso]\n"), 0o600))
	return proc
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
	proc := fakeProc(t, exe)

	sink := new(consumertest.ProfilesSink)
	p, err := newSymbolizationProcessor(zap.NewNop(), sink, true)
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
	require.NoError(t, os.Remove(filepath.Join(proc, "42", "maps")))
	pd = request(pc)
	require.NoError(t, p.ConsumeProfiles(context.Background(), pd))
	check(pd)
	require.Len(t, sink.AllProfiles(), 2)
}

func TestShortNameForms(t *testing.T) {
	p, err := newSymbolizationProcessor(zap.NewNop(), new(consumertest.ProfilesSink), true)
	require.NoError(t, err)
	defer p.Shutdown(context.Background())
	for mangled, want := range map[string]string{
		// at::native::AVX2::copy_kernel(at::TensorIterator&, bool)::{lambda()#1}
		"_ZZN2at6native4AVX211copy_kernelERNS_14TensorIteratorEbENKUlvE_clEv": "at::native::AVX2::copy_kernel()::{lambda()#1}::operator()",
		"__device_stub__ZN2ns6kernelIiEEvPT_":                                 "__device_stub_ns::kernel",
		"_Z24__device_stub__Z4reluPfiPfi":                                     "__device_stub_relu",
		"main":                                                                "main",
	} {
		require.Equal(t, want, p.name(mangled), mangled)
	}
}

func TestShortNames(t *testing.T) {
	exe, pc := binary(t, "c++",
		"namespace ns { template <typename T> __attribute__((noinline)) T twice(T x) { return 2 * x; } }\n"+
			"int main(int c, char **) { return ns::twice<int>(c); }\n", "_ZN2ns5twiceIiEET_S1_")
	proc := fakeProc(t, exe)

	for short, want := range map[bool]string{true: "ns::twice", false: "int ns::twice<int>(int)"} {
		p, err := newSymbolizationProcessor(zap.NewNop(), new(consumertest.ProfilesSink), short)
		require.NoError(t, err)
		p.files.procRoot = proc
		pd := request(pc)
		require.NoError(t, p.ConsumeProfiles(context.Background(), pd))
		require.NoError(t, p.Shutdown(context.Background()))

		dic := pd.Dictionary()
		lines := dic.LocationTable().At(1).Lines()
		require.Positive(t, lines.Len())
		fn := dic.FunctionTable().At(int(lines.At(lines.Len() - 1).FunctionIndex()))
		require.Equal(t, want, dic.StringTable().At(int(fn.NameStrindex())), "short_names: %v", short)
	}
}
