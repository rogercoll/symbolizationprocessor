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
	return &Config{ShortNames: true}
}

func createProfilesProcessor(_ context.Context, set processor.Settings, cfg component.Config, next xconsumer.Profiles) (xprocessor.Profiles, error) {
	return newSymbolizationProcessor(set.Logger, next, cfg.(*Config).ShortNames)
}
