package symbolizationprocessor // import "github.com/rogercoll/processor/symbolizationprocessor"

import (
	"context"
	"fmt"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/consumer/xconsumer"
	"go.opentelemetry.io/collector/pdata/pprofile"

	blazesym "github.com/libbpf/blazesym/go"
)

type symbolizationProcessor struct {
	component.StartFunc
	component.ShutdownFunc

	symbolizer *blazesym.Symbolizer

	next xconsumer.Profiles
}

func newSymbolizationProcessor() (*symbolizationProcessor, error) {
	symbolizer, err := blazesym.NewSymbolizer()
	if err != nil {
		return nil, err
	}

	return &symbolizationProcessor{
		symbolizer: symbolizer,
	}, nil

}

func (p *symbolizationProcessor) Capabilities() consumer.Capabilities {
	return consumer.Capabilities{MutatesData: true}
}

func (p *symbolizationProcessor) ConsumeProfiles(ctx context.Context, pd pprofile.Profiles) error {
	dic := pd.Dictionary()

	for _, rp := range pd.ResourceProfiles().All() {
		pidVal, hasPID := rp.Resource().Attributes().Get("process.pid")
		if !hasPID {
			continue
		}
		pid := pidVal.Int()

		for _, sp := range rp.ScopeProfiles().All() {
			for _, profile := range sp.Profiles().All() {
				for _, sample := range profile.Samples().All() {
					if int(sample.StackIndex()) >= dic.StackTable().Len() {
						continue
					}
					stack := dic.StackTable().At(int(sample.StackIndex()))

					for _, locIdx := range stack.LocationIndices().All() {
						if int(locIdx) >= dic.LocationTable().Len() {
							continue
						}
						loc := dic.LocationTable().At(int(locIdx))
						address := loc.Address()

						if loc.MappingIndex() < 0 || int(loc.MappingIndex()) >= dic.MappingTable().Len() {
							continue
						}
						if loc.Lines().Len() > 0 {
							// already symbolized
							continue
						}

						// skip non mapped address
						// (kernel)
						const userSpaceLimit = uint64(1) << 63
						if address >= userSpaceLimit {
							continue
						}

						symbols, err := p.symbolizer.SymbolizeProcessAbsAddrs([]uint64{address}, uint32(pid))
						if err != nil {
							// TODO: log error
							continue
						}

						sym := symbols[0]
						if sym.Name == "" {
							// fmt.Printf("Skipping due empty symbol name: %v\n", sym.Reason)
							continue
						}
						fmt.Printf("Symbol[0]: %#v\n", symbols)
						line := loc.Lines().AppendEmpty()
						line.SetFunctionIndex(appendFunction(dic, sym.Name, codeInfoFile(sym.CodeInfo)))
						if sym.CodeInfo != nil {
							line.SetLine(int64(sym.CodeInfo.Line))
						}
						for _, inlined := range sym.Inlined {
							iline := loc.Lines().AppendEmpty()
							iline.SetFunctionIndex(appendFunction(dic, inlined.Name, codeInfoFile(inlined.CodeInfo)))
							if inlined.CodeInfo != nil {
								iline.SetLine(int64(inlined.CodeInfo.Line))
							}
						}
					}
				}
			}
		}
	}

	return p.next.ConsumeProfiles(ctx, pd)
}

func appendFunction(dic pprofile.ProfilesDictionary, name, file string) int32 {
	f := dic.FunctionTable().AppendEmpty()
	f.SetNameStrindex(appendString(dic, name))
	f.SetFilenameStrindex(appendString(dic, file))
	return int32(dic.FunctionTable().Len() - 1)
}

func appendString(dic pprofile.ProfilesDictionary, s string) int32 {
	dic.StringTable().Append(s)
	return int32(dic.StringTable().Len() - 1)
}

func codeInfoFile(ci *blazesym.CodeInfo) string {
	if ci == nil {
		return ""
	}
	return ci.File
}
