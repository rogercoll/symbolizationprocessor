package symbolizationprocessor // import "github.com/rogercoll/symbolizationprocessor"

import (
	"context"
	"path/filepath"
	"strings"
	"sync"

	"github.com/ianlancetaylor/demangle"
	blazesym "github.com/libbpf/blazesym/go"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/consumer/xconsumer"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.uber.org/zap"
)

type symbolizationProcessor struct {
	component.StartFunc

	logger *zap.Logger
	next   xconsumer.Profiles
	// name turns blazesym's function names into the ones reported
	name func(string) string

	// The receiver exports one request at a time; this keeps it that way.
	mu         sync.Mutex
	symbolizer *blazesym.Symbolizer
	files      files
}

func newSymbolizationProcessor(logger *zap.Logger, next xconsumer.Profiles, shortNames bool) (*symbolizationProcessor, error) {
	// Short names are demangled here, as blazesym keeps the lists
	symbolizer, err := blazesym.NewSymbolizer(blazesym.SymbolizerWithDemangle(!shortNames))
	if err != nil {
		return nil, err
	}
	name := func(s string) string { return s }
	if shortNames {
		// A name that does not demangle, e.g. from C, stays as it is
		short := func(s string) string {
			return demangle.Filter(s, demangle.NoParams, demangle.NoTemplateParams,
				demangle.NoEnclosingParams, demangle.NoClones)
		}
		name = func(s string) string {
			// nvcc's host stubs are C++ functions named after the kernel's
			// mangled name, e.g. _Z24__device_stub__Z4reluPfiPfi
			if kernel, ok := strings.CutPrefix(short(s), "__device_stub_"); ok {
				return "__device_stub_" + short(kernel)
			}
			return short(s)
		}
	}
	return &symbolizationProcessor{
		symbolizer: symbolizer,
		logger:     logger,
		next:       next,
		name:       name,
		files:      files{procRoot: "/proc", byBuildID: make(map[string]string)},
	}, nil
}

func (p *symbolizationProcessor) Capabilities() consumer.Capabilities {
	return consumer.Capabilities{MutatesData: true}
}

// Shutdown may be called more than once.
func (p *symbolizationProcessor) Shutdown(context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.symbolizer != nil {
		p.symbolizer.Close()
		p.symbolizer = nil
	}
	return nil
}

// ConsumeProfiles names the native frames the profiler sent as addresses.
// Their addresses are ELF virtual addresses of the mapped file, so they are
// symbolized from the file, found through a process that maps it.
func (p *symbolizationProcessor) ConsumeProfiles(ctx context.Context, pd pprofile.Profiles) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	dic := pd.Dictionary()
	locations := dic.LocationTable()

	// The dictionary is shared by all processes of the request: find a process
	// for each location left as an address.
	pids := make(map[int32]int64)
	for _, rp := range pd.ResourceProfiles().All() {
		pid, ok := rp.Resource().Attributes().Get("process.pid")
		if !ok {
			continue
		}
		for _, sp := range rp.ScopeProfiles().All() {
			for _, profile := range sp.Profiles().All() {
				for _, sample := range profile.Samples().All() {
					s := int(sample.StackIndex())
					if s <= 0 || s >= dic.StackTable().Len() {
						continue
					}
					for _, l := range dic.StackTable().At(s).LocationIndices().All() {
						if _, seen := pids[l]; seen || l <= 0 || int(l) >= locations.Len() {
							continue
						}
						loc := locations.At(int(l))
						m := int(loc.MappingIndex())
						if loc.Lines().Len() == 0 && m > 0 && m < dic.MappingTable().Len() {
							pids[l] = pid.Int()
						}
					}
				}
			}
		}
	}

	tables := newTables(dic, p.name)
	byFile := make(map[string][]int32)
	maps := make(map[int64][]string)
	for l, pid := range pids {
		mapping := dic.MappingTable().At(int(locations.At(int(l)).MappingIndex()))
		name := dic.StringTable().At(int(mapping.FilenameStrindex()))
		if path := p.files.path(name, tables.buildID(mapping), pid, maps); path != "" {
			byFile[path] = append(byFile[path], l)
		}
	}

	for path, indices := range byFile {
		addrs := make([]uint64, len(indices))
		for j, l := range indices {
			addrs[j] = locations.At(int(l)).Address()
		}
		syms, err := p.symbolizer.SymbolizeElfVirtOffsets(addrs, path, blazesym.ElfSourceWithDebugSyms(true))
		if err != nil {
			p.logger.Debug("Skipping file", zap.String("path", path), zap.Error(err))
			continue
		}
		for j, sym := range syms {
			if sym.Name != "" {
				tables.addLines(locations.At(int(indices[j])).Lines(), &sym)
			}
		}
	}
	return p.next.ConsumeProfiles(ctx, pd)
}

// tables adds strings and functions to a profiles dictionary, reusing the
// entries it already has.
type tables struct {
	dic       pprofile.ProfilesDictionary
	name      func(string) string
	strings   map[string]int32
	functions map[[2]int32]int32
}

func newTables(dic pprofile.ProfilesDictionary, name func(string) string) *tables {
	t := &tables{
		dic:       dic,
		name:      name,
		strings:   make(map[string]int32, dic.StringTable().Len()),
		functions: make(map[[2]int32]int32, dic.FunctionTable().Len()),
	}
	for i, s := range dic.StringTable().All() {
		if _, ok := t.strings[s]; !ok {
			t.strings[s] = int32(i)
		}
	}
	for i, f := range dic.FunctionTable().All() {
		key := [2]int32{f.NameStrindex(), f.FilenameStrindex()}
		if _, ok := t.functions[key]; !ok {
			t.functions[key] = int32(i)
		}
	}
	return t
}

// buildID returns the GNU build ID the profiler attached to mapping, or "".
func (t *tables) buildID(mapping pprofile.Mapping) string {
	key, ok := t.strings["process.executable.build_id.gnu"]
	if !ok {
		return ""
	}
	for _, a := range mapping.AttributeIndices().All() {
		if attr := t.dic.AttributeTable().At(int(a)); attr.KeyStrindex() == key {
			return attr.Value().Str()
		}
	}
	return ""
}

func (t *tables) str(s string) int32 {
	if i, ok := t.strings[s]; ok {
		return i
	}
	t.dic.StringTable().Append(s)
	i := int32(t.dic.StringTable().Len() - 1)
	t.strings[s] = i
	return i
}

func (t *tables) function(name, file string) int32 {
	key := [2]int32{t.str(name), t.str(file)}
	if i, ok := t.functions[key]; ok {
		return i
	}
	f := t.dic.FunctionTable().AppendEmpty()
	f.SetNameStrindex(key[0])
	f.SetFilenameStrindex(key[1])
	i := int32(t.dic.FunctionTable().Len() - 1)
	t.functions[key] = i
	return i
}

// addLines appends the functions at sym's address, innermost first as OTLP
// wants: those inlined into sym, then sym. Each line is where execution is in
// that function: blazesym gives the address's own location in sym.CodeInfo
// and, for each inlined function, the call site in its caller.
func (t *tables) addLines(lines pprofile.LineSlice, sym *blazesym.Sym) {
	at := sym.CodeInfo
	for k := len(sym.Inlined) - 1; k >= 0; k-- {
		t.addLine(lines, sym.Inlined[k].Name, at)
		at = sym.Inlined[k].CodeInfo
	}
	t.addLine(lines, sym.Name, at)
}

func (t *tables) addLine(lines pprofile.LineSlice, name string, at *blazesym.CodeInfo) {
	line := lines.AppendEmpty()
	file := ""
	if at != nil {
		file = filepath.Join(at.Dir, at.File)
		line.SetLine(int64(at.Line))
	}
	line.SetFunctionIndex(t.function(t.name(name), file))
}
