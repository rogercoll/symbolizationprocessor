package symbolizationprocessor // import "github.com/rogercoll/symbolizationprocessor"

// Config is the configuration for the symbolization processor.
type Config struct {
	// ShortNames demangles C++ and Rust names without their parameter and
	// template lists, as the GPU probe names kernels, so a function keeps one
	// short name. False keeps the full signatures.
	ShortNames bool `mapstructure:"short_names"`
}

// Validate validates the configuration.
func (cfg *Config) Validate() error {
	return nil
}
