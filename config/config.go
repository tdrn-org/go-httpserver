//
// Copyright (c) 2025-2027 Holger de Carne
// SPDX-License-Identifier: MIT
//
// This software may be modified and distributed under the terms
// of the MIT license. See the LICENSE file for details.

// Package config provides types and functions for a fast and easy
// setup of a http server.
package config

import (
	"log/slog"

	"github.com/rs/cors"
	tomlconfig "github.com/tdrn-org/go-config-toml"
	"github.com/tdrn-org/go-httpserver"
	"github.com/tdrn-org/go-httpserver/certificate"
	"github.com/tdrn-org/go-log"
)

// ServerConfig defines the http server configuration and
// can directly be embeeded in your TOML configuration file structure.
type ServerConfig struct {
	Address            string                  `toml:"address"`
	Protocol           ServerProtocol          `toml:"protocol"`
	CertFile           string                  `toml:"cert_file"`
	KeyFile            string                  `toml:"key_file"`
	PublicURL          tomlconfig.URLSpec      `toml:"public_url"`
	TrustedProxies     tomlconfig.NetworkSpecs `toml:"trusted_proxies"`
	TrustedHeaders     []string                `toml:"trusted_headers"`
	AllowedOrigins     []string                `toml:"allowed_origins"`
	AccessLog          string                  `toml:"access_log"`
	AccessLogSizeLimit int64                   `toml:"access_log_size_limit"`
}

// HttpServerOptions derives the necessary http server options to be used
// for applying the http server configuration represented by this instance.
func (cfg *ServerConfig) HttpServerOptions() []httpserver.OptionSetter {
	httpServerOptions := make([]httpserver.OptionSetter, 0)
	// TLS
	if cfg.Protocol == ServerProtocolHttps {
		certificateProvider := &certificate.FileCertificateProvider{
			CertFile: cfg.CertFile,
			KeyFile:  cfg.KeyFile,
		}
		httpServerOptions = append(httpServerOptions, httpserver.WithCertificateProvider(certificateProvider))
	}
	// Proxy configuration
	if len(cfg.TrustedProxies) > 0 {
		httpServerOptions = append(httpServerOptions, httpserver.WithTrustedProxyPolicy(httpserver.AllowNetworks("trusted proxies", cfg.TrustedProxies.Prefixes())))
	}
	if len(cfg.TrustedHeaders) > 0 {
		httpServerOptions = append(httpServerOptions, httpserver.WithTrustedHeaders(cfg.TrustedHeaders...))
	}
	// CORS
	if len(cfg.AllowedOrigins) > 0 {
		corsOptions := &cors.Options{
			AllowedOrigins: cfg.AllowedOrigins,
		}
		httpServerOptions = append(httpServerOptions, httpserver.WithCorsOptions(corsOptions))
	}
	// Access log
	var accessLogConfig *log.Config
	switch cfg.AccessLog {
	case "stdout":
		accessLogConfig = &log.Config{
			Target: log.TargetStdout,
		}
	case "stderr":
		accessLogConfig = &log.Config{
			Target: log.TargetStderr,
		}
	case "":
		// disable Access log
	default:
		accessLogConfig = &log.Config{
			Target:        log.TargetFileText,
			FileName:      cfg.AccessLog,
			FileSizeLimit: cfg.AccessLogSizeLimit,
		}
	}
	if accessLogConfig != nil {
		accessLogLogger := slog.New(log.NewRawHandler(accessLogConfig.GetWriter()))
		httpServerOptions = append(httpServerOptions, httpserver.WithAccessLog(accessLogLogger))
	}
	return httpServerOptions
}

// LogLevel defines the configurable log levels.
type ServerProtocol string

const (
	// ServerProtocolHttp defines the http protocol.
	ServerProtocolHttp ServerProtocol = "http"
	// ServerProtocolHttps defines the https protocol.
	ServerProtocolHttps ServerProtocol = "https"
)

var serverProtocolMarshalMap map[ServerProtocol]string = map[ServerProtocol]string{
	ServerProtocolHttp:  string(ServerProtocolHttp),
	ServerProtocolHttps: string(ServerProtocolHttps),
}

var serverProtocolUnmarshalMap map[string]ServerProtocol = map[string]ServerProtocol{
	string(ServerProtocolHttp):  ServerProtocolHttp,
	string(ServerProtocolHttps): ServerProtocolHttps,
}

func (p ServerProtocol) MarshalText() ([]byte, error) {
	return tomlconfig.MarshalEnum(p, serverProtocolMarshalMap)
}

func (p *ServerProtocol) UnmarshalText(text []byte) error {
	serverProtocol, err := tomlconfig.UnmarshalEnum(serverProtocolUnmarshalMap, text)
	if err != nil {
		return err
	}
	*p = serverProtocol
	return nil
}
