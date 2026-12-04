// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package config

import (
	"net"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	// Host is the address to listen on; empty is all of them.
	Host        string
	Port        int
	ExpoPushURL string
	// ExpoAccessToken authenticates sends to the push service, which refuses
	// unauthenticated ones once the project's enhanced push security is on.
	ExpoAccessToken string
	SigningKey      string // EC P-256 private key PEM for JWT signing (ES256)
	IssuerURL       string // Public URL of this broker (JWT "iss")
	ASAudience      string // Attestation server audience claim
	ASRole          string // Attestation server role claim
	AppleTeamID     string // Apple Developer Team ID
	AppleBundleID   string // App bundle identifier
	Production      bool   // App Store (true) vs TestFlight/dev (false)
}

func Load() *Config {
	port := 8090
	if p := os.Getenv("BROKER_PORT"); p != "" {
		if v, err := strconv.Atoi(p); err == nil {
			port = v
		}
	}

	expoPush := os.Getenv("EXPO_PUSH_URL")
	if expoPush == "" {
		expoPush = "https://exp.host/--/api/v2/push/send"
	}

	asAudience := os.Getenv("AS_AUDIENCE")
	if asAudience == "" {
		// Standardised on privasys.id IdP audience for the platform.
		asAudience = "privasys-platform"
	}

	asRole := os.Getenv("AS_ROLE")
	if asRole == "" {
		asRole = "attestation-server:client"
	}

	signingKey := os.Getenv("SIGNING_KEY")
	if signingKey == "" {
		if f := os.Getenv("SIGNING_KEY_FILE"); f != "" {
			data, err := os.ReadFile(f)
			if err == nil {
				signingKey = string(data)
			}
		}
	}

	return &Config{
		Host:            strings.TrimSpace(os.Getenv("BROKER_HOST")),
		Port:            port,
		ExpoPushURL:     expoPush,
		ExpoAccessToken: strings.TrimSpace(os.Getenv("EXPO_ACCESS_TOKEN")),
		SigningKey:      signingKey,
		IssuerURL:       os.Getenv("ISSUER_URL"),
		ASAudience:      asAudience,
		ASRole:          asRole,
		AppleTeamID:     os.Getenv("APPLE_TEAM_ID"),
		AppleBundleID:   os.Getenv("APPLE_BUNDLE_ID"),
		Production:      os.Getenv("PRODUCTION") == "true",
	}
}

func (c *Config) Addr() string {
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}
