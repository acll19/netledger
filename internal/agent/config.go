package agent

import (
	"os"
	"time"

	"github.com/stretchr/testify/assert/yaml"
)

type Config struct {
	ClassifierConfigPath string        `yaml:"classifierConfigPath"`
	Node                 string        `yaml:"node"`
	StatsPollInterval    time.Duration `yaml:"statsPollInternval"`
	MaxPodEventsAtOnce   int           `yaml:"maxPodEventsAtOnce"`
}

func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}

	var config Config
	err = yaml.Unmarshal(data, &config)
	if err != nil {
		return Config{}, err
	}

	return config, nil
}
