//
// Copyright (c) 2023-2027 Holger de Carne
// SPDX-License-Identifier: MIT
//
// This software may be modified and distributed under the terms
// of the MIT license. See the LICENSE file for details.

package httpserver_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	tomlconfig "github.com/tdrn-org/go-config-toml"
	"github.com/tdrn-org/go-httpserver/config"
)

func TestConfig(t *testing.T) {
	cfg, err := tomlconfig.Load(&config.ServerConfig{}, "testdata/server.toml", []byte{}, true)
	require.NoError(t, err)
	options := cfg.HttpServerOptions()
	require.Len(t, options, 5)
}
