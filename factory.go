package symbolizationprocessor // import "github.com/rogercoll/symbolizationprocessor"

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer/xconsumer"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/xprocessor"

	"github.com/rogercoll/symbolizationprocessor/internal/metadata"
)

// NewFactory returns a new xprocessor.Factory for the symbolization processor.
func NewFactory() xprocessor.Factory {
	return xprocessor.NewFactory(
		metadata.Type,
		createDefaultConfig,
		xprocessor.WithProfiles(createProfilesProcessor, metadata.ProfilesStability),
	)
}

func createDefaultConfig() component.Config {
	return &Config{}
}

func createProfilesProcessor(_ context.Context, _ processor.Settings, _ component.Config, next xconsumer.Profiles) (xprocessor.Profiles, error) {
	p, err := newSymbolizationProcessor()
	if err != nil {
		return nil, err
	}
	p.next = next
	return p, nil
}
